/**
 * Unmocked TCP loopback integration regression tests for:
 *   1. PeerManager.connectPeer() wiring Peer.connType ("full_relay",
 *      "block_relay", "manual", "feeler") on both initial and BIP-324 v2->v1
 *      fallback Peer instances (never defaulting outbound peers to "inbound").
 *   2. Real PeerManager <-> BlockSync BIP-152 high-bandwidth negotiation:
 *      sending sendcmpct(enabled=true, version=2) over real TCP to up to 3
 *      outbound peers post-IBD (never inbound or feeler, never clobbered by a
 *      trailing sendcmpct(false, 2)), and refilling slots on disconnect.
 *   3. End-to-end pushed high-bandwidth cmpctblock at tip+1 over real TCP
 *      reconstructing from Mempool + ScriptExecutionCache and advancing the
 *      active tip in <100ms with zero full-block getdata / getblocktxn.
 *   4. Post-IBD requestBlocks() outbound-first priority over inbound peers,
 *      MSG_CMPCT_BLOCK single-tip fetch at tipDistance <= 2 (and
 *      MSG_WITNESS_BLOCK when > 2 blocks behind), and airtight fallback to
 *      MSG_WITNESS_BLOCK on NOTFOUND(MSG_CMPCT_BLOCK) and getblocktxn timeout.
 */

import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChainDB } from "../storage/database.js";
import { ChainStateManager } from "../chain/state.js";
import { REGTEST, compactToBigInt } from "../consensus/params.js";
import {
  type Block,
  type BlockHeader,
  getBlockHash,
  computeMerkleRoot,
  computeWitnessMerkleRoot,
  encodeBip34Height,
} from "../validation/block.js";
import { HeaderSync } from "../sync/headers.js";
import { BlockSync } from "../sync/blocks.js";
import { PeerManager, ServiceFlags } from "../p2p/manager.js";
import {
  InvType,
  deserializeMessage,
  ipv4ToBuffer,
  parseHeader,
  serializeMessage,
  type NetworkMessage,
} from "../p2p/messages.js";
import {
  createCompactBlockFromBlock,
  COMPACT_BLOCK_VERSION_2,
  MAX_HIGH_BANDWIDTH_PEERS,
} from "../p2p/compact_blocks.js";
import { Mempool } from "../mempool/mempool.js";
import { hash256, sha256Hash } from "../crypto/primitives.js";
import { getTxId, getWTxId, type Transaction } from "../validation/tx.js";

const OP_TRUE_SCRIPT = Buffer.from([0x51]);
const P2WSH_OP_TRUE_SPK = Buffer.concat([
  Buffer.from([0x00, 0x20]),
  sha256Hash(OP_TRUE_SCRIPT),
]);
const REGTEST_SUBSIDY = 50_0000_0000n;

function createCoinbaseTx(
  height: number,
  extraNonce: number = 0,
  value: bigint = REGTEST_SUBSIDY
): Transaction {
  const heightScript = encodeBip34Height(height);
  return {
    version: 1,
    inputs: [
      {
        prevOut: { txid: Buffer.alloc(32, 0), vout: 0xffffffff },
        scriptSig: Buffer.concat([heightScript, Buffer.from([0xff, extraNonce & 0xff])]),
        sequence: 0xffffffff,
        witness: [],
      },
    ],
    outputs: [
      {
        value,
        scriptPubKey: P2WSH_OP_TRUE_SPK,
      },
    ],
    lockTime: 0,
  };
}

function createSpendTx(
  parentTxid: Buffer,
  vout: number,
  outputValue: bigint,
  tag: number = 0
): Transaction {
  const spk = Buffer.alloc(22);
  spk[0] = 0x00;
  spk[1] = 0x14;
  spk[2] = tag & 0xff;
  spk[3] = 0x77;
  return {
    version: 2,
    inputs: [
      {
        prevOut: { txid: parentTxid, vout },
        scriptSig: Buffer.alloc(0),
        sequence: 0xffffffff,
        witness: [OP_TRUE_SCRIPT],
      },
    ],
    outputs: [
      {
        value: outputValue,
        scriptPubKey: spk,
      },
    ],
    lockTime: 0,
  };
}

function mineRegtestBlock(
  prevBlock: Buffer,
  timestamp: number,
  height: number,
  extraTxs: Transaction[] = [],
  extraNonce: number = 0,
  coinbaseValue: bigint = REGTEST_SUBSIDY
): Block {
  const coinbase = createCoinbaseTx(height, extraNonce, coinbaseValue);
  if (extraTxs.some((tx) => tx.inputs.some((inp) => inp.witness.length > 0))) {
    const witnessNonce = Buffer.alloc(32, 0);
    coinbase.inputs[0]!.witness = [witnessNonce];
    const wtxids = [Buffer.alloc(32, 0), ...extraTxs.map((tx) => getWTxId(tx))];
    const witnessRoot = computeWitnessMerkleRoot(wtxids);
    const commitment = hash256(Buffer.concat([witnessRoot, witnessNonce]));
    coinbase.outputs.push({
      value: 0n,
      scriptPubKey: Buffer.concat([
        Buffer.from([0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]),
        commitment,
      ]),
    });
  }
  const transactions = [coinbase, ...extraTxs];
  const txids = transactions.map((tx) => getTxId(tx));
  const merkleRoot = computeMerkleRoot(txids);
  const bits = REGTEST.powLimitBits;
  const target = compactToBigInt(bits);

  for (let nonce = 0; nonce < 2_000_000; nonce++) {
    const header: BlockHeader = {
      version: 4,
      prevBlock,
      merkleRoot,
      timestamp,
      bits,
      nonce,
    };
    const hashValue = BigInt(
      "0x" + Buffer.from(getBlockHash(header)).reverse().toString("hex")
    );
    if (hashValue <= target) {
      return { header, transactions };
    }
  }
  throw new Error(`failed to mine regtest block at height ${height}`);
}

async function waitUntil(
  cond: () => boolean,
  timeoutMs: number = 5000,
  stepMs: number = 15
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return true;
    await Bun.sleep(stepMs);
  }
  return cond();
}

interface LoopbackPeerServer {
  port: number;
  received: NetworkMessage[];
  connectionCount: number;
  v2RejectedCount: number;
  send: (msg: NetworkMessage) => void;
  closeConnections: () => void;
  stop: () => void;
}

interface LoopbackServerOptions {
  startHeight?: number;
  /** Send sendcmpct(false, 2) immediately after verack (or pre-verack if preVerackSendCmpct=true). */
  announceCompactV2?: boolean;
  preVerackSendCmpct?: boolean;
  /** Reject non-v1-magic bytes by closing socket (simulates v1-only peer for BIP-324 fallback). */
  rejectNonV1Magic?: boolean;
  /** Optional custom handler for incoming post-handshake messages. */
  onMessage?: (msg: NetworkMessage, send: (m: NetworkMessage) => void) => void;
}

function makeVersionMsg(startHeight: number, listenPort: number): NetworkMessage {
  return {
    type: "version",
    payload: {
      version: REGTEST.protocolVersion,
      services: ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS,
      timestamp: BigInt(Math.floor(Date.now() / 1000)),
      addrRecv: {
        services: 0n,
        ip: ipv4ToBuffer("127.0.0.1"),
        port: 18444,
      },
      addrFrom: {
        services: ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS,
        ip: ipv4ToBuffer("127.0.0.1"),
        port: listenPort,
      },
      nonce: BigInt(Math.floor(Math.random() * 1_000_000_000) + 1),
      userAgent: "/loopback-test-peer:0.1/",
      startHeight,
      relay: true,
    },
  };
}

/**
 * Start a real TCP v1 Bitcoin peer server on 127.0.0.1:0.
 */
function startLoopbackPeerServer(opts: LoopbackServerOptions = {}): LoopbackPeerServer {
  const received: NetworkMessage[] = [];
  const sockets: Array<{ write: (b: Buffer) => void; end: () => void }> = [];
  let activeSock: { write: (b: Buffer) => void; end: () => void } | null = null;
  let connectionCount = 0;
  let v2RejectedCount = 0;

  const magicBuf = Buffer.alloc(4);
  magicBuf.writeUInt32LE(REGTEST.networkMagic, 0);

  const sendOn = (
    sock: { write: (b: Buffer) => void },
    msg: NetworkMessage
  ): void => {
    sock.write(serializeMessage(REGTEST.networkMagic, msg));
  };

  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(sock) {
        connectionCount++;
        sockets.push(sock);
        activeSock = sock;
        (sock as unknown as { _buf?: Buffer; _checkedMagic?: boolean })._buf = Buffer.alloc(0);
        (sock as unknown as { _checkedMagic?: boolean })._checkedMagic = false;
      },
      data(sock, chunk) {
        const s = sock as unknown as {
          _buf: Buffer;
          _checkedMagic: boolean;
          write: (b: Buffer) => void;
          end: () => void;
        };
        s._buf = Buffer.concat([s._buf ?? Buffer.alloc(0), Buffer.from(chunk)]);

        if (opts.rejectNonV1Magic && !s._checkedMagic && s._buf.length >= 4) {
          s._checkedMagic = true;
          if (!s._buf.subarray(0, 4).equals(magicBuf)) {
            // V1-only peer drops connection on BIP-324 ellswift garbage.
            v2RejectedCount++;
            s.end();
            return;
          }
        }

        while (s._buf.length >= 24) {
          const hdr = parseHeader(s._buf.subarray(0, 24));
          if (!hdr || s._buf.length < 24 + hdr.length) break;
          const payload = s._buf.subarray(24, 24 + hdr.length);
          s._buf = s._buf.subarray(24 + hdr.length);
          const msg = deserializeMessage(hdr, payload);
          received.push(msg);

          if (msg.type === "version") {
            sendOn(s, makeVersionMsg(opts.startHeight ?? 0, server.port));
            if (opts.announceCompactV2 && opts.preVerackSendCmpct) {
              sendOn(s, {
                type: "sendcmpct",
                payload: { enabled: false, version: COMPACT_BLOCK_VERSION_2 },
              });
            }
            sendOn(s, { type: "verack", payload: null });
            if (opts.announceCompactV2 && !opts.preVerackSendCmpct) {
              sendOn(s, {
                type: "sendcmpct",
                payload: { enabled: false, version: COMPACT_BLOCK_VERSION_2 },
              });
            }
          } else if (msg.type === "ping") {
            sendOn(s, { type: "pong", payload: { nonce: msg.payload.nonce } });
          } else if (opts.onMessage) {
            opts.onMessage(msg, (reply) => sendOn(s, reply));
          }
        }
      },
      close(sock) {
        if (activeSock === sock) activeSock = null;
      },
      error() {},
    },
  });

  return {
    port: server.port,
    received,
    get connectionCount() {
      return connectionCount;
    },
    get v2RejectedCount() {
      return v2RejectedCount;
    },
    send(msg: NetworkMessage) {
      if (!activeSock) throw new Error("no active loopback socket");
      sendOn(activeSock, msg);
    },
    closeConnections() {
      for (const s of sockets) {
        try {
          s.end();
        } catch {
          // ignore
        }
      }
      activeSock = null;
    },
    stop() {
      for (const s of sockets) {
        try {
          s.end();
        } catch {
          // ignore
        }
      }
      server.stop(true);
    },
  };
}

interface LoopbackInboundClient {
  received: NetworkMessage[];
  handshakeDone: boolean;
  send: (msg: NetworkMessage) => void;
  close: () => void;
}

/**
 * Connect a real TCP v1 inbound client to a listening PeerManager port.
 */
async function connectInboundLoopbackClient(
  port: number,
  startHeight: number = 0,
  announceCompactV2: boolean = true
): Promise<LoopbackInboundClient> {
  const received: NetworkMessage[] = [];
  let handshakeDone = false;
  let recvBuf = Buffer.alloc(0);

  const sendOn = (sock: { write: (b: Buffer) => void }, msg: NetworkMessage): void => {
    sock.write(serializeMessage(REGTEST.networkMagic, msg));
  };

  let sockRef: { write: (b: Buffer) => void; end: () => void } | null = null;

  const sock = await Bun.connect({
    hostname: "127.0.0.1",
    port,
    socket: {
      open(s) {
        sockRef = s;
        sendOn(s, makeVersionMsg(startHeight, port));
      },
      data(s, chunk) {
        recvBuf = Buffer.concat([recvBuf, Buffer.from(chunk)]);
        while (recvBuf.length >= 24) {
          const hdr = parseHeader(recvBuf.subarray(0, 24));
          if (!hdr || recvBuf.length < 24 + hdr.length) break;
          const payload = recvBuf.subarray(24, 24 + hdr.length);
          recvBuf = recvBuf.subarray(24 + hdr.length);
          const msg = deserializeMessage(hdr, payload);
          received.push(msg);

          if (msg.type === "version") {
            sendOn(s, { type: "verack", payload: null });
          } else if (msg.type === "verack") {
            handshakeDone = true;
            if (announceCompactV2) {
              sendOn(s, {
                type: "sendcmpct",
                payload: { enabled: false, version: COMPACT_BLOCK_VERSION_2 },
              });
            }
          } else if (msg.type === "ping") {
            sendOn(s, { type: "pong", payload: { nonce: msg.payload.nonce } });
          }
        }
      },
      close() {},
      error() {},
    },
  });
  sockRef = sock;

  return {
    received,
    get handshakeDone() {
      return handshakeDone;
    },
    send(msg: NetworkMessage) {
      if (!sockRef) throw new Error("inbound client socket closed");
      sendOn(sockRef, msg);
    },
    close() {
      try {
        sockRef?.end();
      } catch {
        // ignore
      }
    },
  };
}

function getSendCmpctMessages(msgs: NetworkMessage[]): Array<{ enabled: boolean; version: bigint }> {
  const out: Array<{ enabled: boolean; version: bigint }> = [];
  for (const m of msgs) {
    if (m.type === "sendcmpct") {
      out.push({ enabled: m.payload.enabled, version: m.payload.version });
    }
  }
  return out;
}

function getGetDataItems(msgs: NetworkMessage[]): Array<{ type: InvType; hashHex: string }> {
  const out: Array<{ type: InvType; hashHex: string }> = [];
  for (const m of msgs) {
    if (m.type === "getdata") {
      for (const inv of m.payload.inventory) {
        out.push({ type: inv.type, hashHex: inv.hash.toString("hex") });
      }
    }
  }
  return out;
}

describe("PeerManager.connectPeer connType wiring + real TCP BIP-152 compact blocks & outbound-first tip download", () => {
  let tempDir: string;
  let db: ChainDB;
  let headerSync: HeaderSync;
  let chainState: ChainStateManager;
  let origV2Env: string | undefined;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-conntype-cmpct-"));
    origV2Env = process.env.HOTBUNS_BIP324_V2;
    db = new ChainDB(join(tempDir, "blocks.db"));
    await db.open();
    headerSync = new HeaderSync(db, REGTEST);
    headerSync.initGenesis();
    chainState = new ChainStateManager(db, REGTEST);
    await chainState.load();
  });

  afterEach(async () => {
    if (origV2Env === undefined) delete process.env.HOTBUNS_BIP324_V2;
    else process.env.HOTBUNS_BIP324_V2 = origV2Env;
    await db.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  function buildChain(count: number): Block[] {
    const genesis = headerSync.getBestHeader()!;
    const blocks: Block[] = [];
    let prev = genesis.hash;
    let ts = genesis.header.timestamp + 600;
    for (let h = 1; h <= count; h++) {
      const b = mineRegtestBlock(prev, ts, h);
      blocks.push(b);
      prev = getBlockHash(b.header);
      ts += 600;
    }
    return blocks;
  }

  test("PeerManager.connectPeer sets Peer.connType for full_relay, block_relay, manual, feeler, and across BIP-324 v2->v1 fallback", async () => {
    // Enable BIP-324 v2 so connectPeer attempts v2 first and falls back to v1 on v1-only peers.
    delete process.env.HOTBUNS_BIP324_V2;

    const srvFullV1Fallback = startLoopbackPeerServer({ rejectNonV1Magic: true });
    const srvBlockV1Fallback = startLoopbackPeerServer({ rejectNonV1Magic: true });
    const srvManual = startLoopbackPeerServer({ rejectNonV1Magic: true });
    const srvFeeler = startLoopbackPeerServer({ rejectNonV1Magic: true });

    const pm = new PeerManager({
      maxOutbound: 8,
      maxOutboundFullRelay: 4,
      maxOutboundBlockRelay: 2,
      maxInbound: 4,
      params: REGTEST,
      bestHeight: 0,
      datadir: tempDir,
      listen: false,
      dnsSeed: false,
    });

    try {
      // 1. Outbound full_relay through BIP-324 v2 -> v1 fallback path
      const fullPeer = await pm.connectPeer("127.0.0.1", srvFullV1Fallback.port, "full_relay");
      expect(srvFullV1Fallback.v2RejectedCount).toBe(1);
      expect(srvFullV1Fallback.connectionCount).toBe(2);
      expect(fullPeer.connType).toBe("full_relay");
      expect(await waitUntil(() => fullPeer.state === "connected", 3000)).toBe(true);

      // 2. Outbound block_relay through BIP-324 v2 -> v1 fallback path
      const blockPeer = await pm.connectPeer("127.0.0.1", srvBlockV1Fallback.port, "block_relay");
      expect(srvBlockV1Fallback.v2RejectedCount).toBe(1);
      expect(srvBlockV1Fallback.connectionCount).toBe(2);
      expect(blockPeer.connType).toBe("block_relay");
      expect(await waitUntil(() => blockPeer.state === "connected", 3000)).toBe(true);

      // 3. Manual connection (addnode) through v2 -> v1 fallback path
      pm.addAddedNode(`127.0.0.1:${srvManual.port}`);
      const manualPeer = await pm.connectPeer("127.0.0.1", srvManual.port, "full_relay");
      expect(manualPeer.connType).toBe("manual");
      expect(await waitUntil(() => manualPeer.state === "connected", 3000)).toBe(true);

      // 4. Feeler connection through v2 -> v1 fallback path
      const feelerPeer = await pm.connectPeer("127.0.0.1", srvFeeler.port, "feeler");
      expect(feelerPeer.connType as string).toBe("feeler");
      expect(await waitUntil(() => feelerPeer.state === "connected", 3000)).toBe(true);

      // 5. Direct v1 path (no v2 attempt) also sets connType accurately
      process.env.HOTBUNS_BIP324_V2 = "0";
      const srvDirect = startLoopbackPeerServer();
      try {
        const directPeer = await pm.connectPeer("127.0.0.1", srvDirect.port, "block_relay");
        expect(directPeer.connType).toBe("block_relay");
        expect(await waitUntil(() => directPeer.state === "connected", 3000)).toBe(true);
      } finally {
        srvDirect.stop();
      }
    } finally {
      await pm.stop();
      srvFullV1Fallback.stop();
      srvBlockV1Fallback.stop();
      srvManual.stop();
      srvFeeler.stop();
    }
  }, 15_000);

  test("real PeerManager + BlockSync promotes up to 3 outbound peers with sendcmpct(true, 2) over TCP post-IBD, excludes inbound/feeler, and refills on disconnect", async () => {
    process.env.HOTBUNS_BIP324_V2 = "0";
    const blocks = buildChain(2);

    // 4 outbound peers: 2 full_relay (one sends pre-verack sendcmpct!), 2 block_relay
    const out1 = startLoopbackPeerServer({ startHeight: 2, announceCompactV2: true, preVerackSendCmpct: true });
    const out2 = startLoopbackPeerServer({ startHeight: 2, announceCompactV2: true });
    const out3 = startLoopbackPeerServer({ startHeight: 2, announceCompactV2: true });
    const out4 = startLoopbackPeerServer({ startHeight: 2, announceCompactV2: true });
    const feelerSrv = startLoopbackPeerServer({ startHeight: 2, announceCompactV2: true });

    const pm = new PeerManager({
      maxOutbound: 8,
      maxOutboundFullRelay: 4,
      maxOutboundBlockRelay: 4,
      maxInbound: 4,
      params: REGTEST,
      bestHeight: 0,
      datadir: tempDir,
      listen: true,
      bind: ["127.0.0.1"],
      port: 0,
      dnsSeed: false,
      discover: false,
    });

    let bs: BlockSync | null = null;
    let inboundClient: LoopbackInboundClient | null = null;
    try {
      await pm.start();
      const listenPort = pm.getListenPort();

      bs = new BlockSync(db, REGTEST, headerSync, pm, chainState);
      await bs.start();

      // Connect 4 real outbound peers + 1 real feeler + 1 real inbound client
      const p1 = await pm.connectPeer("127.0.0.1", out1.port, "full_relay");
      const p2 = await pm.connectPeer("127.0.0.1", out2.port, "full_relay");
      const p3 = await pm.connectPeer("127.0.0.1", out3.port, "block_relay");
      const p4 = await pm.connectPeer("127.0.0.1", out4.port, "block_relay");
      const pFeeler = await pm.connectPeer("127.0.0.1", feelerSrv.port, "feeler");
      inboundClient = await connectInboundLoopbackClient(listenPort, 2, true);

      expect(
        await waitUntil(
          () =>
            p1.state === "connected" &&
            p2.state === "connected" &&
            p3.state === "connected" &&
            p4.state === "connected" &&
            pFeeler.state === "connected" &&
            inboundClient!.handshakeDone &&
            p1.providesCmpctBlocks &&
            p2.providesCmpctBlocks &&
            p3.providesCmpctBlocks &&
            p4.providesCmpctBlocks,
          4000
        )
      ).toBe(true);

      // Seed headers & deliver initial 2 blocks so BlockSync transitions out of IBD
      await headerSync.processHeaders(blocks.map((b) => b.header), p1);
      await bs.handleBlock(p1, blocks[0]!);
      await bs.handleBlock(p1, blocks[1]!);
      expect(await waitUntil(() => bs!.isIBDComplete(), 3000)).toBe(true);

      const outboundServers = [out1, out2, out3, out4];
      const hasFinalHbSendCmpct = (srv: LoopbackPeerServer): boolean => {
        const sc = getSendCmpctMessages(srv.received).filter(
          (m) => m.version === COMPACT_BLOCK_VERSION_2
        );
        return sc.length > 0 && sc[sc.length - 1]!.enabled === true;
      };

      expect(
        await waitUntil(
          () => outboundServers.filter(hasFinalHbSendCmpct).length === MAX_HIGH_BANDWIDTH_PEERS,
          3000
        )
      ).toBe(true);

      const promoted = outboundServers.filter(hasFinalHbSendCmpct);
      const unpromoted = outboundServers.find((s) => !hasFinalHbSendCmpct(s))!;
      expect(promoted.length).toBe(MAX_HIGH_BANDWIDTH_PEERS);
      expect(unpromoted).toBeDefined();

      // Inbound and feeler peers must NEVER receive sendcmpct(enabled=true, version=2)
      await Bun.sleep(100);
      expect(
        getSendCmpctMessages(inboundClient.received).some((m) => m.enabled === true)
      ).toBe(false);
      expect(
        getSendCmpctMessages(feelerSrv.received).some((m) => m.enabled === true)
      ).toBe(false);

      // Disconnect one promoted outbound peer -> unpromoted 4th outbound peer gets promoted
      promoted[0]!.closeConnections();
      expect(await waitUntil(() => hasFinalHbSendCmpct(unpromoted), 3000)).toBe(true);
    } finally {
      inboundClient?.close();
      if (bs) await bs.stop();
      await pm.stop();
      out1.stop();
      out2.stop();
      out3.stop();
      out4.stop();
      feelerSrv.stop();
    }
  }, 15_000);

  test("end-to-end pushed high-bandwidth cmpctblock over real TCP reconstructs from Mempool + ScriptExecutionCache and advances active tip in <100ms", async () => {
    process.env.HOTBUNS_BIP324_V2 = "0";
    const blocks = buildChain(102);

    const outSrv = startLoopbackPeerServer({ startHeight: 102, announceCompactV2: true });
    const pm = new PeerManager({
      maxOutbound: 4,
      maxOutboundFullRelay: 4,
      maxOutboundBlockRelay: 0,
      maxInbound: 0,
      params: REGTEST,
      bestHeight: 0,
      datadir: tempDir,
      listen: false,
      dnsSeed: false,
    });

    let bs: BlockSync | null = null;
    try {
      bs = new BlockSync(db, REGTEST, headerSync, pm, chainState);
      const mempool = new Mempool(bs.getUTXOManager(), REGTEST, 1_000_000);
      bs.setMempool(mempool);
      await bs.start();

      const peer = await pm.connectPeer("127.0.0.1", outSrv.port, "full_relay");
      expect(await waitUntil(() => peer.state === "connected" && peer.providesCmpctBlocks, 3000)).toBe(true);

      await headerSync.processHeaders(blocks.map((b) => b.header), peer);
      for (const b of blocks) {
        await bs.handleBlock(peer, b);
      }
      expect(await waitUntil(() => bs!.isIBDComplete() && chainState.getBestBlock().height === 102, 4000)).toBe(true);

      // Wait for real sendcmpct(enabled=true, version=2) over TCP
      expect(
        await waitUntil(
          () =>
            getSendCmpctMessages(outSrv.received).some(
              (m) => m.enabled === true && m.version === COMPACT_BLOCK_VERSION_2
            ),
          3000
        )
      ).toBe(true);

      // Insert witness-spending txs into Mempool (populates ScriptExecutionCache)
      const tx1 = createSpendTx(getTxId(blocks[0]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 11);
      const tx2 = createSpendTx(getTxId(blocks[1]!.transactions[0]!), 0, REGTEST_SUBSIDY - 10_000n, 12);
      expect((await mempool.addTransaction(tx1)).accepted).toBe(true);
      expect((await mempool.addTransaction(tx2)).accepted).toBe(true);
      expect(mempool.getScriptExecutionCache().size).toBeGreaterThanOrEqual(2);

      // Mine tip+1 (height 103) and push compact block unsolicited over real TCP
      const tip102 = blocks[101]!;
      const block103 = mineRegtestBlock(
        getBlockHash(tip102.header),
        tip102.header.timestamp + 600,
        103,
        [tx1, tx2],
        0,
        REGTEST_SUBSIDY + 20_000n
      );
      const cmpct = createCompactBlockFromBlock(block103, 99999n);
      outSrv.received.length = 0;

      const t0 = performance.now();
      outSrv.send({ type: "cmpctblock", payload: cmpct });

      const advanced = await waitUntil(
        () => chainState.getBestBlock().height === 103,
        2000,
        2
      );
      const elapsedMs = performance.now() - t0;

      expect(advanced).toBe(true);
      expect(chainState.getBestBlock().hash.equals(getBlockHash(block103.header))).toBe(true);
      expect(elapsedMs).toBeLessThan(100);

      // Zero full-block getdata and zero getblocktxn on the wire
      const fullGets = getGetDataItems(outSrv.received).filter(
        (i) => i.type === InvType.MSG_BLOCK || i.type === InvType.MSG_WITNESS_BLOCK
      );
      expect(fullGets.length).toBe(0);
      expect(outSrv.received.filter((m) => m.type === "getblocktxn").length).toBe(0);
    } finally {
      if (bs) await bs.stop();
      await pm.stop();
      outSrv.stop();
    }
  }, 15_000);

  test("post-IBD requestBlocks prefers outbound peers over inbound peers and uses MSG_CMPCT_BLOCK at tipDistance<=2 (MSG_WITNESS_BLOCK when >2 behind)", async () => {
    process.env.HOTBUNS_BIP324_V2 = "0";
    const blocks = buildChain(6);

    const outSrv = startLoopbackPeerServer({ startHeight: 1, announceCompactV2: true });
    const pm = new PeerManager({
      maxOutbound: 4,
      maxOutboundFullRelay: 4,
      maxOutboundBlockRelay: 0,
      maxInbound: 4,
      params: REGTEST,
      bestHeight: 0,
      datadir: tempDir,
      listen: true,
      bind: ["127.0.0.1"],
      port: 0,
      dnsSeed: false,
      discover: false,
    });

    let bs: BlockSync | null = null;
    let inboundClient: LoopbackInboundClient | null = null;
    try {
      await pm.start();
      const listenPort = pm.getListenPort();

      bs = new BlockSync(db, REGTEST, headerSync, pm, chainState);
      const mempool = new Mempool(bs.getUTXOManager(), REGTEST, 1_000_000);
      bs.setMempool(mempool);
      await bs.start();

      const outPeer = await pm.connectPeer("127.0.0.1", outSrv.port, "full_relay");
      inboundClient = await connectInboundLoopbackClient(listenPort, 1, true);
      expect(
        await waitUntil(
          () =>
            outPeer.state === "connected" &&
            outPeer.providesCmpctBlocks &&
            inboundClient!.handshakeDone &&
            pm.getConnectedPeers().length === 2,
          4000
        )
      ).toBe(true);

      const inPeer = pm.getConnectedPeers().find((p) => p.port !== outSrv.port)!;
      expect(inPeer).toBeDefined();
      expect(inPeer.connType).toBe("inbound");
      expect(outPeer.connType).toBe("full_relay");

      // Sync block 1 FROM THE INBOUND PEER via handleBlock after setting pending so
      // inbound has blocksDelivered=1 > outbound's 0!
      await headerSync.processHeaders([blocks[0]!.header], inPeer);
      // Wait for block 1 to be requested (or deliver it cleanly via handleBlock)
      const b1Hex = getBlockHash(blocks[0]!.header).toString("hex");
      const piIn = (bs as unknown as { peerInFlight: Map<string, { blocksDelivered: number; lastResponse: number }> }).peerInFlight;
      await bs.handleBlock(inPeer, blocks[0]!);
      expect(await waitUntil(() => bs!.isIBDComplete() && chainState.getBestBlock().height === 1, 3000)).toBe(true);
      const inKey = `${inPeer.host}:${inPeer.port}`;
      if (piIn.has(inKey)) {
        piIn.get(inKey)!.blocksDelivered = 5;
        piIn.get(inKey)!.lastResponse = Date.now();
      } else {
        piIn.set(inKey, {
          count: 0,
          lastResponse: Date.now(),
          stallTimeout: 120_000,
          blocksDelivered: 5,
          cooldownUntil: 0,
        } as any);
      }
      void b1Hex;

      // Now BOTH inbound and outbound announce tip+1 (height 2): outbound MUST win
      // and receive MSG_CMPCT_BLOCK (tipDistance = 1 <= 2)!
      outSrv.received.length = 0;
      inboundClient.received.length = 0;

      outPeer.updateSyncedHeaders(2);
      inPeer.updateSyncedHeaders(2);
      await headerSync.processHeaders([blocks[1]!.header], outPeer);

      const block2Hex = getBlockHash(blocks[1]!.header).toString("hex");
      expect(
        await waitUntil(
          () => getGetDataItems(outSrv.received).some((i) => i.hashHex === block2Hex),
          3000
        )
      ).toBe(true);

      const outItems = getGetDataItems(outSrv.received).filter((i) => i.hashHex === block2Hex);
      expect(outItems[0]!.type).toBe(InvType.MSG_CMPCT_BLOCK);
      expect(
        getGetDataItems(inboundClient.received).filter((i) => i.hashHex === block2Hex).length
      ).toBe(0);

      // Deliver block 2 to advance tip to 2
      outSrv.send({ type: "block", payload: { block: blocks[1]! } });
      expect(await waitUntil(() => chainState.getBestBlock().height === 2, 3000)).toBe(true);

      // Now announce 4 blocks (heights 3..6 => tipDistance = 4 > 2) and keep
      // heights 3..5 already pending so requestBlocks queues ONLY 1 block (height 6)
      // to outPeer (hashes.length === 1, tipDistance = 4 > 2): it MUST still use
      // MSG_WITNESS_BLOCK (never MSG_CMPCT_BLOCK) when > 2 blocks behind tip!
      outSrv.received.length = 0;
      const state = (bs as unknown as {
        state: {
          pendingBlocks: Map<string, { height: number; peer: string; requestedAt: number; timeout: number }>;
          nextHeightToRequest: number;
        };
      }).state;
      for (const hIdx of [2, 3, 4]) {
        state.pendingBlocks.set(getBlockHash(blocks[hIdx]!.header).toString("hex"), {
          height: hIdx + 1,
          peer: "other:8333",
          requestedAt: Date.now(),
          timeout: 15_000,
        });
      }
      outPeer.updateSyncedHeaders(6);
      await headerSync.processHeaders(blocks.slice(2).map((b) => b.header), outPeer);

      const block6Hex = getBlockHash(blocks[5]!.header).toString("hex");
      expect(
        await waitUntil(
          () => getGetDataItems(outSrv.received).some((i) => i.hashHex === block6Hex),
          3000
        )
      ).toBe(true);
      const catchupItems = getGetDataItems(outSrv.received).filter((i) => i.hashHex === block6Hex);
      expect(catchupItems.length).toBe(1);
      expect(catchupItems[0]!.type).toBe(InvType.MSG_WITNESS_BLOCK);
    } finally {
      inboundClient?.close();
      if (bs) await bs.stop();
      await pm.stop();
      outSrv.stop();
    }
  }, 15_000);

  test("MSG_CMPCT_BLOCK NOTFOUND and getblocktxn timeout cleanly fall back to MSG_WITNESS_BLOCK without stalling", async () => {
    process.env.HOTBUNS_BIP324_V2 = "0";
    const blocks = buildChain(102);

    // Block 103 will have a tx NOT in mempool so cmpctblock requires getblocktxn.
    const missingTx = createSpendTx(
      getTxId(blocks[0]!.transactions[0]!),
      0,
      REGTEST_SUBSIDY - 10_000n,
      55
    );
    const block103 = mineRegtestBlock(
      getBlockHash(blocks[101]!.header),
      blocks[101]!.header.timestamp + 600,
      103,
      [missingTx],
      0,
      REGTEST_SUBSIDY + 10_000n
    );
    const block103Hash = getBlockHash(block103.header);
    const block103Hex = block103Hash.toString("hex");

    const block104 = mineRegtestBlock(
      block103Hash,
      block103.header.timestamp + 600,
      104
    );
    const block104Hash = getBlockHash(block104.header);
    const block104Hex = block104Hash.toString("hex");

    // Server A: replies NOTFOUND(MSG_CMPCT_BLOCK) for block 103;
    // for block 104, answers MSG_WITNESS_BLOCK when requested.
    const srvA = startLoopbackPeerServer({
      startHeight: 102,
      announceCompactV2: true,
      onMessage(msg, send) {
        if (msg.type === "getdata") {
          for (const inv of msg.payload.inventory) {
            const hex = inv.hash.toString("hex");
            if (hex === block103Hex && inv.type === InvType.MSG_CMPCT_BLOCK) {
              send({
                type: "notfound",
                payload: { inventory: [{ type: InvType.MSG_CMPCT_BLOCK, hash: inv.hash }] },
              });
            } else if (hex === block104Hex && inv.type === InvType.MSG_WITNESS_BLOCK) {
              send({ type: "block", payload: { block: block104 } });
            }
          }
        }
      },
    });

    // Server B: answers MSG_WITNESS_BLOCK for block 103;
    // for block 104, sends cmpctblock with missing tx and IGNORES getblocktxn (simulating timeout),
    // then answers MSG_WITNESS_BLOCK when fallback arrives!
    const missingTx104 = createSpendTx(
      getTxId(blocks[1]!.transactions[0]!),
      0,
      REGTEST_SUBSIDY - 10_000n,
      56
    );
    const block104WithTx = mineRegtestBlock(
      block103Hash,
      block103.header.timestamp + 600,
      104,
      [missingTx104],
      0,
      REGTEST_SUBSIDY + 10_000n
    );
    const block104WithTxHash = getBlockHash(block104WithTx.header);
    const block104WithTxHex = block104WithTxHash.toString("hex");
    const cmpct104 = createCompactBlockFromBlock(block104WithTx, 42424n);

    // Block 105: peerB silently ignores MSG_CMPCT_BLOCK (no cmpctblock reply at all),
    // then answers MSG_WITNESS_BLOCK after the 15s full-stall fallback.
    const block105 = mineRegtestBlock(
      block104WithTxHash,
      block104WithTx.header.timestamp + 600,
      105
    );
    const block105Hash = getBlockHash(block105.header);
    const block105Hex = block105Hash.toString("hex");

    const srvB = startLoopbackPeerServer({
      startHeight: 102,
      announceCompactV2: true,
      onMessage(msg, send) {
        if (msg.type === "getdata") {
          for (const inv of msg.payload.inventory) {
            const hex = inv.hash.toString("hex");
            if (hex === block103Hex && inv.type === InvType.MSG_WITNESS_BLOCK) {
              send({ type: "block", payload: { block: block103 } });
            } else if (hex === block104WithTxHex && inv.type === InvType.MSG_CMPCT_BLOCK) {
              send({ type: "cmpctblock", payload: cmpct104 });
            } else if (hex === block104WithTxHex && inv.type === InvType.MSG_WITNESS_BLOCK) {
              send({ type: "block", payload: { block: block104WithTx } });
            } else if (hex === block105Hex && inv.type === InvType.MSG_WITNESS_BLOCK) {
              send({ type: "block", payload: { block: block105 } });
            }
          }
        }
        // Deliberately ignore getblocktxn for block 104 AND MSG_CMPCT_BLOCK for block 105!
      },
    });

    const pm = new PeerManager({
      maxOutbound: 4,
      maxOutboundFullRelay: 4,
      maxOutboundBlockRelay: 0,
      maxInbound: 0,
      params: REGTEST,
      bestHeight: 0,
      datadir: tempDir,
      listen: false,
      dnsSeed: false,
    });

    let bs: BlockSync | null = null;
    try {
      bs = new BlockSync(db, REGTEST, headerSync, pm, chainState);
      const mempool = new Mempool(bs.getUTXOManager(), REGTEST, 1_000_000);
      bs.setMempool(mempool);
      await bs.start();

      const peerA = await pm.connectPeer("127.0.0.1", srvA.port, "full_relay");
      const peerB = await pm.connectPeer("127.0.0.1", srvB.port, "full_relay");
      expect(
        await waitUntil(
          () =>
            peerA.state === "connected" &&
            peerB.state === "connected" &&
            peerA.providesCmpctBlocks &&
            peerB.providesCmpctBlocks,
          3000
        )
      ).toBe(true);

      await headerSync.processHeaders(blocks.map((b) => b.header), peerA);
      for (const b of blocks) {
        await bs.handleBlock(peerA, b);
      }
      expect(await waitUntil(() => bs!.isIBDComplete() && chainState.getBestBlock().height === 102, 4000)).toBe(true);

      // Negative control: an unsolicited NOTFOUND(MSG_CMPCT_BLOCK) from a non-assigned peer
      // (peerB) for block 103 BEFORE it is requested must NOT poison compactFailedBlocks!
      srvB.send({
        type: "notfound",
        payload: { inventory: [{ type: InvType.MSG_CMPCT_BLOCK, hash: block103Hash }] },
      });
      await Bun.sleep(50);

      // Part 1: peerA has delivered 102 blocks so requestBlocks picks peerA first for block 103
      // with MSG_CMPCT_BLOCK (proving peerB's unsolicited NOTFOUND did not poison compactFailedBlocks).
      // peerA replies NOTFOUND(MSG_CMPCT_BLOCK) -> BlockSync must immediately clear pending and
      // ask peerB with MSG_WITNESS_BLOCK (< 900ms, BEFORE the 1.5s hedge!).
      srvA.received.length = 0;
      srvB.received.length = 0;
      peerA.updateSyncedHeaders(103);
      peerB.updateSyncedHeaders(103);
      const tNotFound = performance.now();
      await headerSync.processHeaders([block103.header], peerA);

      expect(await waitUntil(() => chainState.getBestBlock().height === 103, 900, 10)).toBe(true);
      expect(performance.now() - tNotFound).toBeLessThan(900);
      expect(
        getGetDataItems(srvA.received).some(
          (i) => i.hashHex === block103Hex && i.type === InvType.MSG_CMPCT_BLOCK
        )
      ).toBe(true);
      expect(
        getGetDataItems(srvB.received).some(
          (i) => i.hashHex === block103Hex && i.type === InvType.MSG_WITNESS_BLOCK
        )
      ).toBe(true);

      // Part 2: Disconnect peerA so only peerB remains, then announce block 104 (with missing tx).
      // peerB sends cmpctblock -> BlockSync sends getblocktxn -> peerB ignores getblocktxn.
      // Age blockTxnRequestedAt past BLOCKTXN_FALLBACK_TIMEOUT_MS (5s) while keeping requestedAt
      // strictly BELOW TIP_BLOCK_STALL_TIMEOUT (15s) so handleStalled() exercises the fast 5s
      // getblocktxn fallback branch directly (not the 15s full-stall branch)!
      pm.disconnectPeer(`127.0.0.1:${srvA.port}`);
      expect(await waitUntil(() => pm.getConnectedPeers().length === 1, 2000)).toBe(true);

      srvB.received.length = 0;
      peerB.updateSyncedHeaders(104);
      await headerSync.processHeaders([block104WithTx.header], peerB);

      // Wait for getblocktxn to arrive at peerB
      expect(
        await waitUntil(
          () => srvB.received.some((m) => m.type === "getblocktxn"),
          3000
        )
      ).toBe(true);

      const state = (bs as unknown as {
        state: {
          pendingBlocks: Map<string, { requestedAt: number; blockTxnRequestedAt?: number }>;
        };
      }).state;
      const pending104 = state.pendingBlocks.get(block104WithTxHex);
      expect(pending104).toBeDefined();
      expect(pending104!.blockTxnRequestedAt).toBeDefined();
      pending104!.requestedAt = Date.now() - 6_000; // < 15s TIP_BLOCK_STALL_TIMEOUT
      pending104!.blockTxnRequestedAt = Date.now() - 6_000; // >= 5s BLOCKTXN_FALLBACK_TIMEOUT_MS
      bs.handleStalled();

      expect(await waitUntil(() => chainState.getBestBlock().height === 104, 3000)).toBe(true);
      const b104Gets = getGetDataItems(srvB.received).filter((i) => i.hashHex === block104WithTxHex);
      // First getdata was MSG_CMPCT_BLOCK, fast fallback getdata was MSG_WITNESS_BLOCK (never a 2nd MSG_CMPCT_BLOCK!)
      expect(b104Gets.filter((i) => i.type === InvType.MSG_CMPCT_BLOCK).length).toBe(1);
      expect(b104Gets.filter((i) => i.type === InvType.MSG_WITNESS_BLOCK).length).toBeGreaterThanOrEqual(1);

      // Part 3: Full-stall fallback when peerB ignores MSG_CMPCT_BLOCK completely (no cmpctblock reply):
      // age requestedAt past TIP_BLOCK_STALL_TIMEOUT (15s) -> handleStalled() marks compactFailedBlocks
      // and re-requests block 105 with MSG_WITNESS_BLOCK instead of looping on MSG_CMPCT_BLOCK.
      srvB.received.length = 0;
      peerB.updateSyncedHeaders(105);
      await headerSync.processHeaders([block105.header], peerB);

      expect(
        await waitUntil(
          () =>
            getGetDataItems(srvB.received).some(
              (i) => i.hashHex === block105Hex && i.type === InvType.MSG_CMPCT_BLOCK
            ),
          3000
        )
      ).toBe(true);

      const pending105 = state.pendingBlocks.get(block105Hex);
      expect(pending105).toBeDefined();
      pending105!.requestedAt = Date.now() - 20_000; // > 15s TIP_BLOCK_STALL_TIMEOUT
      bs.handleStalled();

      expect(await waitUntil(() => chainState.getBestBlock().height === 105, 3000)).toBe(true);
      const b105Gets = getGetDataItems(srvB.received).filter((i) => i.hashHex === block105Hex);
      expect(b105Gets.filter((i) => i.type === InvType.MSG_CMPCT_BLOCK).length).toBe(1);
      expect(b105Gets.filter((i) => i.type === InvType.MSG_WITNESS_BLOCK).length).toBeGreaterThanOrEqual(1);
    } finally {
      if (bs) await bs.stop();
      await pm.stop();
      srvA.stop();
      srvB.stop();
    }
  }, 20_000);
});
