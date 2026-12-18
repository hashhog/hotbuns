/**
 * Regression tests for Part B (DONE Cell 3b):
 *   1. Outbound full-relay pre-VERACK handshake deadline disconnects stalled
 *      peers promptly and triggers an immediate refill dial.
 *   2. PeerManager.fillConnections() dials needed full-relay candidates
 *      concurrently in bounded parallel batches without serial head-of-line
 *      blocking on a TCP-blackhole candidate.
 *   3. CLI supports --maxoutboundfullrelay=<N> and defaults mainnet to
 *      maxOutboundFullRelay=10 (maxOutbound=12) while keeping
 *      MAX_OUTBOUND_FULL_RELAY === 8 intact for unit tests.
 *
 * Control: HOTBUNS_UNIT_CHILD=1 bun test ./src/p2p/outbound_full_relay_headroom.test.ts
 */
import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as cli from "../cli/cli.js";
import { REGTEST } from "../consensus/params.js";
import {
  deserializeMessage,
  ipv4ToBuffer,
  parseHeader,
  serializeMessage,
  type NetworkMessage,
} from "./messages.js";
import * as managerMod from "./manager.js";
import { MAX_OUTBOUND_FULL_RELAY, PeerManager, ServiceFlags } from "./manager.js";
import { Peer } from "./peer.js";

/** Start a raw TCP server that accepts connections and NEVER responds (stalls pre-VERACK). */
function startSilentStallServer(): { port: number; stop: () => void } {
  const sockets: Array<{ end: () => void }> = [];
  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(sock) {
        sockets.push(sock);
      },
      data() {
        // Deliberately silent: accepts TCP, never sends VERSION or VERACK.
      },
      close() {},
      error() {},
    },
  });
  return {
    port: server.port,
    stop: () => {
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

/** Start a minimal v1 Bitcoin peer server that completes VERSION + VERACK cleanly. */
function startGoodHandshakeServer(): { port: number; stop: () => void } {
  const sockets: Array<{ end: () => void }> = [];
  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(sock) {
        sockets.push(sock);
        (sock as unknown as { _buf?: Buffer })._buf = Buffer.alloc(0);
      },
      data(sock, chunk) {
        const s = sock as unknown as { _buf: Buffer; write: (b: Buffer) => void };
        s._buf = Buffer.concat([s._buf ?? Buffer.alloc(0), Buffer.from(chunk)]);
        while (s._buf.length >= 24) {
          const hdr = parseHeader(s._buf.subarray(0, 24));
          if (!hdr || s._buf.length < 24 + hdr.length) break;
          const payload = s._buf.subarray(24, 24 + hdr.length);
          s._buf = s._buf.subarray(24 + hdr.length);
          const msg: NetworkMessage = deserializeMessage(hdr, payload);
          if (msg.type === "version") {
            const ver = serializeMessage(REGTEST.networkMagic, {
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
                  port: server.port,
                },
                nonce: BigInt(Math.floor(Math.random() * 1_000_000_000) + 1),
                userAgent: "/good-test-peer:0.1/",
                startHeight: 100,
                relay: true,
              },
            });
            const verack = serializeMessage(REGTEST.networkMagic, {
              type: "verack",
              payload: null,
            });
            s.write(ver);
            s.write(verack);
          }
        }
      },
      close() {},
      error() {},
    },
  });
  return {
    port: server.port,
    stop: () => {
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

describe("Part B: outbound full-relay handshake timeout, parallel refill, and mainnet headroom", () => {
  let tempDir: string;
  let origV2Env: string | undefined;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "hotbuns-3b-peers-"));
    origV2Env = process.env.HOTBUNS_BIP324_V2;
    process.env.HOTBUNS_BIP324_V2 = "0";
  });

  afterEach(async () => {
    if (origV2Env === undefined) delete process.env.HOTBUNS_BIP324_V2;
    else process.env.HOTBUNS_BIP324_V2 = origV2Env;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("exports OUTBOUND_HANDSHAKE_TIMEOUT_MS in [15s, 20s] and disconnects pre-VERACK stalled outbound peers to refill immediately", async () => {
    const exportedTimeout = (
      managerMod as unknown as { OUTBOUND_HANDSHAKE_TIMEOUT_MS?: number }
    ).OUTBOUND_HANDSHAKE_TIMEOUT_MS;
    expect(exportedTimeout).toBeDefined();
    expect(exportedTimeout!).toBeGreaterThanOrEqual(15_000);
    expect(exportedTimeout!).toBeLessThanOrEqual(20_000);

    const silent = startSilentStallServer();
    const good = startGoodHandshakeServer();

    const manager = new PeerManager({
      maxOutbound: 1,
      maxOutboundFullRelay: 1,
      maxOutboundBlockRelay: 0,
      maxInbound: 0,
      params: REGTEST,
      bestHeight: 100,
      datadir: tempDir,
      listen: false,
      dnsSeed: false,
      outboundHandshakeTimeoutMs: 250,
    } as managerMod.PeerManagerConfig);

    try {
      // Mark running without triggering DNS/maintenance intervals.
      (manager as unknown as { running: boolean }).running = true;

      // Seed the good peer as the refill candidate in knownAddresses.
      const goodKey = `127.0.0.1:${good.port}`;
      (
        manager as unknown as {
          knownAddresses: Map<string, unknown>;
        }
      ).knownAddresses.set(goodKey, {
        host: "127.0.0.1",
        port: good.port,
        services: ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS,
        lastSeen: Date.now(),
        banScore: 0,
        lastConnected: 0,
      });

      // Connect to the silent TCP server -> stays pre-VERACK ("handshaking").
      const stalledPeer = await manager.connectPeer("127.0.0.1", silent.port, "full_relay");
      expect(stalledPeer.state).toBe("handshaking");
      expect(manager.getConnectedPeers().length).toBe(0);

      // Wait up to 2s for the 250ms outbound handshake deadline to disconnect
      // the silent peer AND trigger an immediate refill to the good peer.
      const deadline = Date.now() + 2_000;
      while (Date.now() < deadline) {
        const connected = manager.getConnectedPeers();
        if (
          stalledPeer.state === "disconnected" &&
          connected.some((p) => p.port === good.port && p.state === "connected")
        ) {
          break;
        }
        await Bun.sleep(25);
      }

      expect(stalledPeer.state).toBe("disconnected");
      const connected = manager.getConnectedPeers();
      expect(connected.length).toBe(1);
      expect(connected[0]!.port).toBe(good.port);
      expect(connected[0]!.state).toBe("connected");
    } finally {
      await manager.stop();
      silent.stop();
      good.stop();
    }
  });

  it("fillConnections dials needed full-relay candidates concurrently without serial head-of-line blocking", async () => {
    const manager = new PeerManager({
      maxOutbound: 3,
      maxOutboundFullRelay: 3,
      maxOutboundBlockRelay: 0,
      maxInbound: 0,
      params: REGTEST,
      bestHeight: 100,
      datadir: tempDir,
      listen: false,
      dnsSeed: false,
    });

    try {
      (manager as unknown as { running: boolean }).running = true;

      // 4 candidates in distinct /16s: first blackholes TCP for 600ms, others succeed in 10ms.
      const candidates = [
        { host: "11.1.0.1", port: 8333 },
        { host: "12.2.0.1", port: 8333 },
        { host: "13.3.0.1", port: 8333 },
        { host: "14.4.0.1", port: 8333 },
      ];
      (
        manager as unknown as {
          getCandidateAddresses: () => Array<{
            host: string;
            port: number;
            services: bigint;
            lastSeen: number;
            banScore: number;
            lastConnected: number;
          }>;
        }
      ).getCandidateAddresses = () =>
        candidates.map((c) => ({
          host: c.host,
          port: c.port,
          services: ServiceFlags.NODE_NETWORK | ServiceFlags.NODE_WITNESS,
          lastSeen: Date.now(),
          banScore: 0,
          lastConnected: 0,
        }));

      const dialStartMs = new Map<string, number>();
      const connectedOrder: string[] = [];
      const t0 = performance.now();

      (
        manager as unknown as {
          connectPeer: (host: string, port: number, connType?: string) => Promise<Peer>;
        }
      ).connectPeer = async (host: string, port: number) => {
        dialStartMs.set(host, performance.now() - t0);
        if (host === "11.1.0.1") {
          await Bun.sleep(600);
          throw new Error("Connection timeout (simulated TCP blackhole)");
        }
        await Bun.sleep(15);
        connectedOrder.push(host);
        const key = `${host}:${port}`;
        const fakePeer = {
          host,
          port,
          state: "connected",
          handshakeComplete: true,
          connectedTime: Date.now(),
          disconnect: () => {},
        } as unknown as Peer;
        (manager as unknown as { peers: Map<string, Peer> }).peers.set(key, fakePeer);
        (
          manager as unknown as { peerConnectionType: Map<string, string> }
        ).peerConnectionType.set(key, "full_relay");
        (
          manager as unknown as { outboundNetGroups: Set<string> }
        ).outboundNetGroups.add(`ipv4:${host.split(".").slice(0, 2).join(".")}`);
        return fakePeer;
      };

      const fillPromise = (
        manager as unknown as { fillConnections: () => Promise<void> }
      ).fillConnections();

      // After 150ms (long before the 600ms blackhole finishes), the fast peers
      // must ALREADY have been dialed concurrently and connected!
      await Bun.sleep(150);
      expect(connectedOrder.length).toBeGreaterThanOrEqual(2);
      expect(dialStartMs.get("12.2.0.1")).toBeDefined();
      expect(dialStartMs.get("12.2.0.1")!).toBeLessThan(100);
      expect(dialStartMs.get("13.3.0.1")).toBeDefined();
      expect(dialStartMs.get("13.3.0.1")!).toBeLessThan(100);

      // Once the blackhole times out, the 4th candidate fills the 3rd slot.
      await fillPromise;
      expect(connectedOrder.length).toBe(3);
      expect(connectedOrder).toContain("14.4.0.1");
    } finally {
      await manager.stop();
    }
  });

  it("CLI supports --maxoutboundfullrelay and defaults mainnet to 10 full-relay (12 outbound) while MAX_OUTBOUND_FULL_RELAY === 8", () => {
    expect(MAX_OUTBOUND_FULL_RELAY).toBe(8);

    // Explicit flag parsing
    const explicit = cli.parseArgs([
      "bun",
      "script.ts",
      "--maxoutboundfullrelay=11",
    ]);
    expect(
      (explicit.config as { maxOutboundFullRelay?: number }).maxOutboundFullRelay,
    ).toBe(11);

    const resolveFn = (
      cli as unknown as {
        resolvePeerManagerOutboundLimits?: (
          cfg: cli.NodeConfig,
        ) => { maxOutbound: number; maxOutboundFullRelay?: number };
      }
    ).resolvePeerManagerOutboundLimits;
    expect(resolveFn).toBeDefined();

    // Mainnet default (unset flags): 10 full-relay, 12 total outbound headroom
    const mainnetDefaults = cli.parseArgs(["bun", "script.ts"]);
    expect(mainnetDefaults.config.network).toBe("mainnet");
    expect(mainnetDefaults.config.maxOutbound).toBe(8); // backward-compatible default in NodeConfig
    const mainnetLimits = resolveFn!(mainnetDefaults.config);
    expect(mainnetLimits.maxOutboundFullRelay).toBe(10);
    expect(mainnetLimits.maxOutbound).toBe(12);

    // Explicit --max-outbound on mainnet is respected
    const mainnetCustomOut = cli.parseArgs(["bun", "script.ts", "--max-outbound=6"]);
    expect(resolveFn!(mainnetCustomOut.config).maxOutbound).toBe(6);

    // Explicit --maxoutboundfullrelay on mainnet is respected
    const mainnetCustomFull = cli.parseArgs([
      "bun",
      "script.ts",
      "--maxoutboundfullrelay=14",
    ]);
    const customLimits = resolveFn!(mainnetCustomFull.config);
    expect(customLimits.maxOutboundFullRelay).toBe(14);
    expect(customLimits.maxOutbound).toBeGreaterThanOrEqual(16);

    // Non-mainnet (regtest/testnet) keeps PeerManager's default (8 full-relay)
    const regtestDefaults = cli.parseArgs(["bun", "script.ts", "--network=regtest"]);
    const regtestLimits = resolveFn!(regtestDefaults.config);
    expect(regtestLimits.maxOutbound).toBe(8);
    expect(regtestLimits.maxOutboundFullRelay).toBeUndefined();
  });
});
