/**
 * Command-line interface for hotbuns Bitcoin full node.
 *
 * Handles argument parsing, node startup/shutdown, and RPC client commands.
 */

import * as os from "os";
import { fatalMessage, isFatal, setAbortAction } from "../chain/fatal.js";
import * as path from "path";
import * as fs from "fs";
import { EventEmitter } from "events";

import { ChainDB, BlockStatus, DBPrefix } from "../storage/database.js";
import { PruneManager, PRUNE_TARGET_MANUAL } from "../storage/pruning.js";
import { reconcileNTxProvenanceOnce } from "../storage/ntx_provenance.js";
import { BufferReader, BufferWriter } from "../wire/serialization.js";
import { deserializeBlock } from "../validation/block.js";
import { ChainStateManager } from "../chain/state.js";
import { acceptImportedBlock } from "../chain/import_block.js";
import { TipNotifier } from "../chain/tip_notifier.js";
import { ChainstateManager, getAssumeutxoData, loadCampaignAssumeutxo, persistAssumeutxoTailHeaders } from "../chain/snapshot.js";
import { applySnapshotHistoryServices, recordSnapshotOrigin } from "../chain/snapshot_origin.js";
import { UTXOManager } from "../chain/utxo.js";
import { Mempool } from "../mempool/mempool.js";
import { OrphanPool } from "../mempool/orphan_pool.js";
import { dumpMempool, loadMempool } from "../mempool/persist.js";
import { FeeEstimator } from "../fees/estimator.js";
import { PeerManager, DEFAULT_MAX_CONNECTIONS } from "../p2p/manager.js";
import { parseExternalIP } from "../p2p/localaddr.js";
import {
  ProxyManager,
  type MultiProxyConfig,
  type ProxyConfig as SocksProxyConfig,
} from "../p2p/proxy.js";
import { HeaderSync } from "../sync/headers.js";
import { BlockSync } from "../sync/blocks.js";
import { RPCServer, type RPCServerConfig, type RPCServerDeps } from "../rpc/server.js";
import { RESTServer, type RESTServerConfig, type RESTServerDeps } from "../rpc/rest.js";
import { BlockFilterIndex, PersistentCoinStatsIndex, TxoSpenderIndex } from "../storage/indexes.js";
import { InventoryRelay } from "../p2p/relay.js";
import { getTxId, getTxTotalSize, getTxVSize, getWTxId } from "../validation/tx.js";
import { InvType, type NetworkMessage, type InvVector } from "../p2p/messages.js";
import { Wallet, WalletManager } from "../wallet/wallet.js";
import { MAINNET, TESTNET, TESTNET4, REGTEST, disableAssumeValid, type ConsensusParams } from "../consensus/params.js";
import { Logger, setLogger } from "../logger/logger.js";
import { runSupervisorFromArgv } from "./supervisor.js";
import { TxIngressQueue } from "../p2p/tx_ingress.js";
import { LoopLagMonitor } from "../logger/loop_lag.js";
import { parseFallbackFee } from "../wallet/fallbackfee.js";

/**
 * Node configuration options.
 */
export interface NodeConfig {
  datadir: string;
  network: "mainnet" | "testnet" | "testnet4" | "regtest";
  rpcPort: number;
  /** -rpcuser. Unset by default: like Core, only the cookie works until set. */
  rpcUser?: string;
  /** -rpcpassword. Unset by default (see rpcUser). */
  rpcPassword?: string;
  maxOutbound: number;
  /** Optional explicit cap on full-relay outbound peers (`--maxoutboundfullrelay=<N>`). */
  maxOutboundFullRelay?: number;
  /** True when `--max-outbound` / `maxoutbound=` was explicitly supplied by the operator. */
  maxOutboundExplicit?: boolean;
  listen: boolean;
  port: number;
  /**
   * Repeatable Core-style `-bind=<addr>[:port]`. When omitted the P2P
   * listener binds all interfaces (`0.0.0.0` and `[::]`). Pass
   * `--bind=127.0.0.1` to restrict to loopback.
   */
  bind?: string[];
  /**
   * Cap on total P2P connections (Core `-maxconnections`, default 125).
   * Inbound slots = max(0, maxconnections - maxoutbound) so an inbound
   * flood cannot starve outbound sync.
   */
  maxConnections?: number;
  /** Prometheus metrics port (0 = disabled). */
  metricsPort: number;
  logLevel: "debug" | "info" | "warn" | "error";
  connect?: string[];
  /**
   * Mirrors Bitcoin Core's `-dnsseed` (default on). Set false by
   * `--nodnsseed` or `--dnsseed=0` to suppress DNS-seed resolution at
   * startup. Independent of `--connect` (which forces connect-only mode and
   * skips DNS regardless). Plumbed into PeerManager as `dnsSeed`.
   */
  dnsSeed?: boolean;
  /**
   * Core `-externalip=<ip>[:port]`: our own public address(es) to advertise
   * to peers. Repeatable and/or comma-separated. A bare IP uses the P2P
   * listen port. Implies `discover=false` unless `--discover` is given.
   */
  externalIP?: string[];
  /**
   * Core `-discover`: learn our public address from what outbound peers
   * report (VERSION addr_recv). Default on; off when `--externalip` is set
   * unless given explicitly (see {@link resolveDiscover}).
   */
  discover?: boolean;
  /**
   * Force FULL script verification of all history by disabling assume-valid.
   * Mirrors Bitcoin Core `-assumevalid=0`. Set true by `--noassumevalid`,
   * `--assumevalid=0`, or env `HOTBUNS_ASSUMEVALID=0`. When true, the base
   * consensus params are passed through `disableAssumeValid()` (zeroes
   * assumeValidHeight + clears the assumedValid hash), so the shouldSkipScripts
   * gate always falls through to full verification. Used by the mainnet-replay
   * harness.
   */
  noAssumeValid?: boolean;
  addnode?: string[];
  /** Prune target in MiB (0 = disabled, minimum 550 MiB if enabled). */
  prune?: number;
  /** Path to directory with blk*.dat files, or "-" for framed stdin. */
  importBlocks?: string;
  /**
   * Path to a Bitcoin Core-format UTXO snapshot file (assumeutxo).
   * Surfaced as `--load-snapshot=<path>`. The file MUST be a Core
   * snapshot — header is the 5-byte magic `utxo\xff` plus version 2
   * metadata, followed by per-txid groups of compressed Coins.
   *
   * (HDOG, hotbuns' previous custom format, has been retired.)
   */
   loadSnapshot?: string;
  /**
   * Daemonize the node (fork to background and detach).  Mirrors Bitcoin
   * Core's `-daemon` (init.cpp via `util::ForkDaemon`).  hotbuns is built on
   * Bun, which does not expose POSIX `daemon(3)`; instead the parent
   * re-execs itself with `Bun.spawn(..., { stdio: "ignore" })` and the
   * `--internal-daemon-child` flag, then exits.
   */
  daemon: boolean;
  /**
   * Marks the child of a `--daemon` re-exec.  Internal flag: the user
   * never sets this; the parent invocation strips `--daemon` and adds
   * this in the spawn argv.  The presence of this flag tells the child
   * "you are the detached worker, do not fork again".
   */
  internalDaemonChild: boolean;
  /**
   * Parent-process supervisor. When set, `main()` spawns the node as a
   * child, treats SIGSEGV/SIGILL (and Bun's "panic: Segmentation fault"
   * banner) as CRASHED rather than a stall/"behind", and restarts the
   * child so it resumes from the datadir. Opt-in: `--supervise` or
   * HOTBUNS_SUPERVISE=1. The 401723 / 340890 Bun 1.3.11 JSC GC crashes
   * are this class — not a poison block.
   */
  supervise?: boolean;
  /** Restarts after a hard crash. Default 3 when `--supervise` is on. */
  superviseRestarts?: number;
  /**
   * Child of a `--supervise` re-exec. Internal: do not wrap again.
   */
  internalSupervisedChild?: boolean;
  /**
   * Optional path to an alternate config file.  When set, overrides the
   * default `<datadir>/hotbuns.conf` lookup.  Mirrors Bitcoin Core's
   * `-conf=<file>` argument.
   */
  conf?: string;
  /**
   * PID file path.  Defaults to `<datadir>/hotbuns.pid`.  When the node
   * starts it writes its own PID to this file; on graceful shutdown the
   * file is removed.  Mirrors Bitcoin Core's `g_pidfile_path` (init.cpp
   * `CreatePidFile` / `RemovePidFile`).
   */
  pid?: string;
  /**
   * Force log output to console (stdout/stderr).  Mirrors Bitcoin Core's
   * `-printtoconsole`; default is "on when no log file is configured,
   * off otherwise".  Setting this explicitly (true) forces console-on
   * regardless of file-logging state.
   */
  printToConsole?: boolean;
  /**
   * Repeatable debug categories (`-debug=net`, `-debug=mempool`, ...).
   * `-debug=all` / `-debug=1` enables every category; `-debug=none` /
   * `-debug=0` disables them.  Plumbed into the process logger by
   * {@link startNode}.
   */
  debug?: string[];
  /**
   * Optional file descriptor that the supervisor passes via
   * `Bun.spawn({ stdio })`. When set, the node writes "ready\n" to this
   * fd once startup completes — equivalent to systemd's
   * `Type=notify` / sd_notify("READY=1") protocol, but minimal.
   */
  readyFd?: number;
  /**
   * Number of parallel script-verification workers for IBD ConnectBlock.
   * 1  = sequential (benchmark baseline).
   * >1 = Bun Worker pool (clamped to 15, matching Core MAX_SCRIPTCHECK_THREADS).
   * 0 / undefined = auto (hardware concurrency).
   */
  scriptThreads?: number;
  /**
   * Whether we advertise NODE_BLOOM (service bit 4) and therefore honor
   * BIP-35 "mempool" requests.  Mirrors Bitcoin Core's `-peerbloomfilters`.
   * Default false, matching Bitcoin Core's `DEFAULT_PEERBLOOMFILTERS = false`
   * (see bitcoin-core/src/net_processing.h).
   *
   * Reference: bitcoin-core net_processing.cpp ProcessMessage() handler
   * for NetMsgType::MEMPOOL — the gate is `peer.m_our_services & NODE_BLOOM`.
   */
  peerBloomFilters: boolean;
  /**
   * UTXO database cache size in MiB. Mirrors Bitcoin Core's `-dbcache`
   * argument. Bitcoin Core defaults to `nDefaultDbCache = 450` MiB
   * (init.cpp); hotbuns keeps the historical 512 MiB default that the
   * test fixtures expect.
   *
   * Plumbed through to UTXOManager construction sites (state.ts,
   * snapshot.ts, sync/blocks.ts, test/benchmark.ts) as
   * `cacheBytes = dbcacheMB * 1024 * 1024`.
   */
  dbcacheMB: number;
  /**
   * Mempool size bound in MB (1 MB = 1,000,000 bytes). Mirrors Bitcoin
   * Core's `-maxmempool` (kernel/mempool_options.h, default 300).
   */
  maxMempoolMB: number;
  /**
   * Enable the read-only REST API server (`/rest/*`). Mirrors Bitcoin
   * Core's `-rest` (default OFF in init.cpp via `DEFAULT_REST_ENABLE =
   * false`). When true, the RESTServer binds on `restPort` (or rpcPort
   * if not separately set) at 127.0.0.1 — same auth-free, GET-only
   * surface as Core's REST.
   *
   * Reference: bitcoin-core/src/rest.cpp, bitcoin-core/src/init.cpp
   * (`-rest` arg + `RegisterHTTPHandler("/rest/", ...)`).
   */
  rest: boolean;
  /**
   * Optional dedicated REST listener port. When undefined, REST shares
   * the RPC port — Core's behavior when `-rest=1` is set without a
   * separate listener (REST handlers are registered on the existing
   * HTTPServer). hotbuns runs RPC and REST as two separate Bun.serve
   * instances, so we default to `rpcPort + 1` when REST is enabled and
   * no `--rest-port` was given.
   */
  restPort?: number;
  /**
   * Enable the BIP-157/158 compact block filter index. Mirrors Bitcoin
   * Core's `-blockfilterindex=basic` (only filtertype Core ships).
   * Default OFF (matches Core's `DEFAULT_BLOCKFILTERINDEX = false`).
   *
   * When enabled, every connected block produces a GCS filter (over
   * output scriptPubKeys + spent input scriptPubKeys) which is stored
   * in the chain DB under prefix `BLOCK_FILTER` + filter-header chain
   * under `FILTER_HEADER`. Used by `/rest/blockfilter/...` and
   * `/rest/blockfilterheaders/...` endpoints.
   *
   * Reference: BIP-157, BIP-158, bitcoin-core/src/index/blockfilterindex.cpp
   */
  blockfilterindex: boolean;
  /**
   * Core -fallbackfee as given (BTC/kvB string; bare flag = ""). Parsed and
   * validated like Core's ParseMoney at startup (parseFallbackFee); unset =
   * 0 = disabled, Core's default.
   */
  fallbackfee?: string;
  /**
   * Enable the per-height UTXO coinstats index. Mirrors Bitcoin Core's
   * `-coinstatsindex` (default OFF: DEFAULT_COINSTATSINDEX = false).
   *
   * When enabled, every connected/disconnected block maintains a running
   * MuHash3072 over the UTXO set plus txouts/total_amount/bogosize, persisted
   * as a self-contained per-height snapshot under DB prefix `COIN_STATS`. Lets
   * `gettxoutsetinfo "muhash" <hash_or_height>` answer for a HISTORICAL height
   * (byte-exact vs Core) and `getindexinfo` report the index. Without it, a
   * non-tip hash_or_height errors with -8.
   *
   * Reference: bitcoin-core/src/index/coinstatsindex.cpp,
   *            bitcoin-core/src/kernel/coinstats.cpp
   */
  coinstatsindex: boolean;
  /**
   * Enable the txospenderindex. Mirrors Bitcoin Core's `-txospenderindex`
   * (default OFF: DEFAULT_TXOSPENDERINDEX = false).
   *
   * When enabled, every connected/disconnected block maintains a
   * spent-outpoint -> spending-tx mapping (txid + confirming block hash + full
   * spending-tx bytes) under DB prefix `TXO_SPENDER`. Backs the CONFIRMED-spend
   * path of the `gettxspendingprevout` RPC. Without it, a `gettxspendingprevout`
   * request that the mempool cannot answer (and is not mempool_only) errors with
   * -1 "Mempool lacks a relevant spend, and txospenderindex is unavailable."
   *
   * Reference: bitcoin-core/src/index/txospenderindex.cpp,
   *            bitcoin-core/src/rpc/mempool.cpp::gettxspendingprevout
   */
  txospenderindex: boolean;
  /**
   * Mirrors Bitcoin Core's `-txindex` (DEFAULT_TXINDEX = false). Without it
   * getrawtransaction answers -5 for a confirmed tx unless the caller passes
   * the containing block's hash; with it the txid -> block lookup is used.
   */
  txindex: boolean;
  /**
   * Path to an ASMap binary file for ASN-aware peer grouping.
   * Mirrors Bitcoin Core's `-asmap=<file>` (init.cpp:540).
   * Relative paths are resolved against the network-specific datadir.
   * When null/undefined, falls back to the legacy /16 (IPv4) or /32 (IPv6)
   * prefix-based bucketing.
   *
   * Reference: bitcoin-core/src/util/asmap.h/cpp,
   *            bitcoin-core/src/netgroup.h/cpp,
   *            bitcoin-core/src/init.cpp:1590-1605
   */
  asmapPath?: string | null;
  /**
   * Default SOCKS5 proxy for outbound connections (host:port). Mirrors
   * Bitcoin Core's `-proxy=<ip:port>`. When set, ALL outbound clearnet
   * connections route through this proxy, and (unless `--onion` is also
   * set) Tor `.onion` addresses route through it as well.
   *
   * Reference: bitcoin-core/src/init.cpp `-proxy`, netbase.cpp Socks5().
   */
  proxy?: string;
  /**
   * Dedicated SOCKS5 proxy for Tor `.onion` addresses (host:port).
   * Mirrors Bitcoin Core's `-onion=<ip:port>`. Overrides `--proxy` for
   * `.onion` destinations. Typically points at the local Tor daemon's
   * SOCKS5 listener (default 127.0.0.1:9050).
   *
   * Reference: bitcoin-core/src/init.cpp `-onion`.
   */
  onion?: string;
  /**
   * I2P SAM bridge endpoint (host:port). Mirrors Bitcoin Core's
   * `-i2psam=<ip:port>`. When set, outbound connections to `.b32.i2p`
   * destinations and inbound listening are handled via the I2P SAM v3.1
   * bridge.
   *
   * Reference: bitcoin-core/src/init.cpp `-i2psam`, i2p.cpp Session.
   */
  i2psam?: string;
  /**
   * Indicate that CJDNS (fc00::/8 IPv6) is reachable. Mirrors Bitcoin
   * Core's `-cjdnsreachable`. CJDNS peers are routed directly (no SOCKS5);
   * setting this flag opts in to attempting outbound CJDNS connects.
   *
   * Reference: bitcoin-core/src/init.cpp `-cjdnsreachable`.
   */
  cjdnsReachable?: boolean;
  /**
   * Optional path to a PEM-encoded TLS certificate (or full chain) for
   * the JSON-RPC HTTP server. MUST be paired with {@link rpcTlsKey}.
   * When both are set, the RPC listener serves HTTPS via Bun.serve's
   * built-in TLS support (BoringSSL); when both are unset, the listener
   * stays on plaintext HTTP (backward-compat).
   *
   * Bitcoin Core relies on a TLS reverse proxy in front of HTTP RPC.
   * hotbuns supports that pattern too, but Bun has a first-class TLS
   * runtime so we also expose direct termination for environments
   * that prefer one fewer hop (W119 follow-up; FIX-64).
   *
   * Reference: bitcoin-core/src/httpserver.cpp (no native TLS),
   *            Bun.serve docs (`tls: { cert, key }`).
   */
  rpcTlsCert?: string;
  /** Path to PEM-encoded private key, paired with {@link rpcTlsCert}. */
  rpcTlsKey?: string;
}

/**
 * Result of argument parsing.
 */
export interface ParsedArgs {
  command: string;
  config: NodeConfig;
  args: string[];
}

/** Mainnet full-relay outbound target (+2 headroom above DONE Cell 3b's >= 8 floor). */
export const MAINNET_DEFAULT_MAX_OUTBOUND_FULL_RELAY = 10;

/** Mainnet total outbound target (10 full-relay + 2 block-relay) when --max-outbound is unset. */
export const MAINNET_DEFAULT_MAX_OUTBOUND = 12;

/**
 * Resolve effective PeerManager outbound limits from merged CLI + config-file
 * settings. On mainnet, defaults to 10 full-relay (12 total outbound) when
 * unset so live mainnet keeps +2 headroom above the >= 8 full-relay floor
 * without changing PeerManager's default MAX_OUTBOUND_FULL_RELAY === 8 in unit
 * tests or non-mainnet networks.
 */
export function resolvePeerManagerOutboundLimits(
  config: Pick<
    NodeConfig,
    "network" | "maxOutbound" | "maxOutboundFullRelay" | "maxOutboundExplicit"
  >,
): { maxOutbound: number; maxOutboundFullRelay?: number } {
  if (config.network === "mainnet") {
    const maxOutboundFullRelay =
      config.maxOutboundFullRelay ?? MAINNET_DEFAULT_MAX_OUTBOUND_FULL_RELAY;
    const maxOutbound = config.maxOutboundExplicit
      ? config.maxOutbound
      : Math.max(MAINNET_DEFAULT_MAX_OUTBOUND, maxOutboundFullRelay + 2);
    return { maxOutbound, maxOutboundFullRelay };
  }
  return {
    maxOutbound: config.maxOutbound,
    ...(config.maxOutboundFullRelay !== undefined
      ? { maxOutboundFullRelay: config.maxOutboundFullRelay }
      : {}),
  };
}

/** Mempool byte bound from `-maxmempool` (MB = 1,000,000 bytes, like Core). */
export function mempoolMaxBytes(config: Pick<NodeConfig, "maxMempoolMB">): number {
  return (config.maxMempoolMB ?? 300) * 1_000_000;
}

/**
 * Default configuration values.
 */
const DEFAULT_CONFIG: NodeConfig = {
  datadir: path.join(os.homedir(), ".hotbuns"),
  network: "mainnet",
  rpcPort: 8332,
  // No rpcUser/rpcPassword: Core has no default RPC credentials. Without
  // -rpcpassword only the random <datadir>/.cookie authenticates
  // (httprpc.cpp InitRPCAuthentication). A built-in pair let any local
  // process drive the node (audit 2026-10-29 C3).
  maxOutbound: 8,
  listen: true,
  port: 8333,
  metricsPort: 9332,
  logLevel: "info",
  peerBloomFilters: false,
  dbcacheMB: 512,
  maxMempoolMB: 300,
  daemon: false,
  internalDaemonChild: false,
  supervise: false,
  internalSupervisedChild: false,
  rest: false,
  blockfilterindex: false,
  coinstatsindex: false,
  txospenderindex: false,
  txindex: false,
};

/**
 * Get default RPC port for a network.
 */
function getDefaultRpcPort(network: string): number {
  switch (network) {
    case "testnet":
      return 18332;
    case "testnet4":
      return 48332;
    case "regtest":
      return 18443;
    default:
      return 8332;
  }
}

/**
 * Get default P2P port for a network.
 */
function getDefaultP2PPort(network: string): number {
  switch (network) {
    case "testnet":
      return 18333;
    case "testnet4":
      return 48333;
    case "regtest":
      return 18444;
    default:
      return 8333;
  }
}

/**
 * Parse command-line arguments into a command and configuration.
 */
export function parseArgs(argv: string[]): ParsedArgs {
  // argv typically includes 'bun', script path, then actual arguments
  // Start from index 2 to skip those
  const args = argv.slice(2);

  const config: NodeConfig = { ...DEFAULT_CONFIG };
  const remainingArgs: string[] = [];
  let command = "start"; // Default command

  // Parse first non-flag argument as command
  let foundCommand = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];

    if (arg.startsWith("--")) {
      // Parse flag
      const [key, value] = parseFlag(arg);

      switch (key) {
        case "datadir":
          if (value) config.datadir = value;
          break;
        case "network":
          if (value === "mainnet" || value === "testnet" || value === "testnet4" || value === "regtest") {
            config.network = value;
          }
          break;
        case "rpc-port":
        case "rpcport":
          if (value) config.rpcPort = parseInt(value, 10);
          break;
        case "rpc-user":
          if (value) config.rpcUser = value;
          break;
        case "rpc-password":
          if (value) config.rpcPassword = value;
          break;
        case "max-outbound":
        case "maxoutbound":
          if (value) {
            const parsed = parseInt(value, 10);
            if (!Number.isNaN(parsed) && parsed >= 0) {
              config.maxOutbound = parsed;
              config.maxOutboundExplicit = true;
            }
          }
          break;
        case "maxoutboundfullrelay":
        case "max-outbound-full-relay":
          if (value) {
            const parsed = parseInt(value, 10);
            if (!Number.isNaN(parsed) && parsed >= 0) {
              config.maxOutboundFullRelay = parsed;
            }
          }
          break;
        case "maxconnections":
        case "max-connections":
          if (value) config.maxConnections = parseInt(value, 10);
          break;
        case "bind":
          if (value) {
            config.bind = config.bind || [];
            config.bind.push(value);
          }
          break;
        case "listen":
          config.listen = value !== "0" && value !== "false";
          break;
        case "port":
        case "p2p-port":
          if (value) config.port = parseInt(value, 10);
          break;
        case "metrics-port":
        case "metricsport":
          if (value) config.metricsPort = parseInt(value, 10);
          break;
        case "log-level":
          if (
            value === "debug" ||
            value === "info" ||
            value === "warn" ||
            value === "error"
          ) {
            config.logLevel = value;
          }
          break;
        case "connect":
          if (value) {
            config.connect = config.connect || [];
            config.connect.push(value);
          }
          break;
        case "dnsseed":
          // Mirrors Bitcoin Core `-dnsseed=0/1`. Default is on; explicit
          // "0"/"false" disables DNS seeding.
          config.dnsSeed = !(value === "0" || value === "false");
          break;
        case "nodnsseed":
          // Mirrors Bitcoin Core `-nodnsseed` (bare flag). clearbit
          // main.zig:267 sets config.dns_seed=false.
          config.dnsSeed = false;
          break;
        case "externalip":
          // Core `-externalip=<ip>[:port]`, repeatable and comma-separated.
          if (value) {
            config.externalIP = config.externalIP || [];
            for (const part of value.split(",")) {
              if (part.trim()) config.externalIP.push(part.trim());
            }
          }
          break;
        case "discover":
          // Core `-discover` (bare = on, =0/false = off).
          config.discover = !(value === "0" || value === "false");
          break;
        case "nodiscover":
          config.discover = false;
          break;
        case "assumevalid":
          // Mirrors Bitcoin Core `-assumevalid=<hex>`. Only the disable form
          // (`=0`) is honored here — used by the mainnet-replay harness to
          // force FULL script verification of all history. Any non-zero value
          // leaves the fleet-standard params hash in place.
          if (value === "0") config.noAssumeValid = true;
          break;
        case "noassumevalid":
          // Bare flag form of `--assumevalid=0`.
          config.noAssumeValid = true;
          break;
        case "addnode":
          if (value) {
            config.addnode = config.addnode || [];
            config.addnode.push(value);
          }
          break;
        case "prune":
          if (value) {
            const pruneVal = parseInt(value, 10);
            if (!isNaN(pruneVal)) {
              // Bitcoin Core semantics (init.cpp:524 + blockmanager_args.cpp):
              //   0      → disabled
              //   1      → manual mode (RPC only, no auto-prune)
              //   2..549 → invalid
              //   N≥550  → auto-prune to N MiB
              if (pruneVal < 0) {
                console.error("Error: --prune cannot be negative");
                process.exit(1);
              }
              if (pruneVal > 1 && pruneVal < 550) {
                console.error("Error: --prune must be at least 550 MiB (or 0=off, 1=manual)");
                process.exit(1);
              }
              config.prune = pruneVal;
            }
          }
          break;
        case "import-blocks":
          if (value) config.importBlocks = value;
          break;
        case "load-snapshot":
          if (value) config.loadSnapshot = value;
          break;
        case "script-threads":
          if (value) {
            const n = parseInt(value, 10);
            // 0 = auto (Core -par=0). Upper bound is applied in
            // clampScriptThreads (MAX_SCRIPTCHECK_THREADS = 15).
            if (!isNaN(n) && n >= 0) config.scriptThreads = n;
          }
          break;
        case "peerbloomfilters":
        case "peer-bloom-filters":
          // Bitcoin Core flag `-peerbloomfilters`.  Accept 0/1, true/false,
          // and the bare `--peerbloomfilters` (treated as true).
          if (value === undefined || value === "1" || value === "true") {
            config.peerBloomFilters = true;
          } else if (value === "0" || value === "false") {
            config.peerBloomFilters = false;
          }
          break;
        case "maxmempool":
          // Bitcoin Core flag `-maxmempool=N` — mempool bound in MB.
          if (value !== undefined) {
            const maxMempoolVal = parseInt(value, 10);
            if (!isNaN(maxMempoolVal) && maxMempoolVal > 0) {
              config.maxMempoolMB = maxMempoolVal;
            }
          }
          break;
        case "dbcache":
          // Bitcoin Core flag `-dbcache=N` — UTXO cache in MiB. Plumbed
          // through to all UTXOManager construction sites.
          if (value !== undefined) {
            const dbcacheVal = parseInt(value, 10);
            if (!isNaN(dbcacheVal) && dbcacheVal > 0) {
              config.dbcacheMB = dbcacheVal;
            }
          }
          break;
        case "daemon":
          // Bitcoin Core flag `-daemon`. Bare flag or "=1" enables; "=0"
          // disables (so a config-file `daemon=1` line can be overridden
          // on the command line).
          if (value === undefined || value === "1" || value === "true") {
            config.daemon = true;
          } else if (value === "0" || value === "false") {
            config.daemon = false;
          }
          break;
        case "internal-daemon-child":
          // Internal handoff flag set by the parent of a `--daemon`
          // re-exec.  Never set by the user.
          config.internalDaemonChild = true;
          break;
        case "supervise":
          // Parent watches the node child. A Bun SIGSEGV is CRASHED
          // (process dead), not "behind". Bare / =1 / =true enables.
          if (value === undefined || value === "1" || value === "true") {
            config.supervise = true;
          } else if (value === "0" || value === "false") {
            config.supervise = false;
          }
          break;
        case "supervise-restarts":
          if (value !== undefined) {
            const n = parseInt(value, 10);
            if (!isNaN(n) && n >= 0) config.superviseRestarts = n;
          }
          break;
        case "internal-supervised-child":
          config.internalSupervisedChild = true;
          break;
        case "conf":
          // Bitcoin Core flag `-conf=<file>`.  Promotes the config-file
          // path from the fixed `<datadir>/hotbuns.conf` to a
          // user-overridable absolute or relative path.
          if (value) config.conf = value;
          break;
        case "pid":
          // Bitcoin Core flag `-pid=<file>`. Default is
          // `<datadir>/hotbuns.pid`; an explicit value (including a
          // relative path) wins. `-pid=` (empty) disables PID-file
          // writing.
          if (value !== undefined) config.pid = value;
          break;
        case "printtoconsole":
        case "print-to-console":
          // Bitcoin Core flag `-printtoconsole`. Bare or `=1`/`=true`
          // enables; `=0`/`=false` disables.
          if (value === undefined || value === "1" || value === "true") {
            config.printToConsole = true;
          } else if (value === "0" || value === "false") {
            config.printToConsole = false;
          }
          break;
        case "debug":
          // Bitcoin Core flag `-debug=<category>`. Repeatable; `=all`/`=1`
          // enables every category, `=none`/`=0` disables.  An empty
          // value (`--debug`) is treated as "all" to match Core.
          if (value === undefined || value === "") {
            config.debug = config.debug || [];
            config.debug.push("all");
          } else {
            config.debug = config.debug || [];
            config.debug.push(value);
          }
          break;
        case "ready-fd":
        case "readyfd":
          // Optional supervisor fd for "ready\n" handoff. Mirrors a
          // minimal slice of systemd `Type=notify`.
          if (value !== undefined) {
            const fd = parseInt(value, 10);
            if (!isNaN(fd) && fd >= 0) config.readyFd = fd;
          }
          break;
        case "rest":
          // Bitcoin Core flag `-rest`. Bare or `=1`/`=true` enables;
          // `=0`/`=false` disables. Default OFF (matches Core's
          // `DEFAULT_REST_ENABLE = false`).
          if (value === undefined || value === "1" || value === "true") {
            config.rest = true;
          } else if (value === "0" || value === "false") {
            config.rest = false;
          }
          break;
        case "rest-port":
        case "restport":
          if (value !== undefined) {
            const restPortVal = parseInt(value, 10);
            if (!isNaN(restPortVal) && restPortVal > 0) config.restPort = restPortVal;
          }
          break;
        case "fallbackfee":
          // Bitcoin Core `-fallbackfee=<amt>` in BTC/kvB; validated (and a bad
          // value refuses startup) in startNode via parseFallbackFee.
          config.fallbackfee = value ?? "";
          break;
        case "blockfilterindex":
          // Bitcoin Core flag `-blockfilterindex=basic`. Bare flag,
          // `=1`/`=true`/`=basic` enables; `=0`/`=false` disables.
          // Default OFF (matches Core's
          // `DEFAULT_BLOCKFILTERINDEX = false`). Only the `basic`
          // filter type is supported (BIP-158).
          if (
            value === undefined ||
            value === "1" ||
            value === "true" ||
            value === "basic"
          ) {
            config.blockfilterindex = true;
          } else if (value === "0" || value === "false") {
            config.blockfilterindex = false;
          }
          break;
        case "coinstatsindex":
          // Bitcoin Core flag `-coinstatsindex=1`. Bare flag / `=1` / `=true`
          // enables; `=0` / `=false` disables. Default OFF (matches Core's
          // `DEFAULT_COINSTATSINDEX = false`). Enables per-height
          // gettxoutsetinfo via the UTXO MuHash index.
          if (value === undefined || value === "1" || value === "true") {
            config.coinstatsindex = true;
          } else if (value === "0" || value === "false") {
            config.coinstatsindex = false;
          }
          break;
        case "txindex":
          // Bitcoin Core flag `-txindex=1`. Bare flag / `=1` / `=true`
          // enables; `=0` / `=false` disables. Default OFF.
          if (value === undefined || value === "1" || value === "true") {
            config.txindex = true;
          } else if (value === "0" || value === "false") {
            config.txindex = false;
          }
          break;
        case "txospenderindex":
          // Bitcoin Core flag `-txospenderindex=1`. Bare flag / `=1` / `=true`
          // enables; `=0` / `=false` disables. Default OFF (matches Core's
          // `DEFAULT_TXOSPENDERINDEX = false`). Enables the spent-outpoint ->
          // spending-tx mapping backing gettxspendingprevout.
          if (value === undefined || value === "1" || value === "true") {
            config.txospenderindex = true;
          } else if (value === "0" || value === "false") {
            config.txospenderindex = false;
          }
          break;
        case "asmap":
          // Bitcoin Core flag `-asmap=<file>` (init.cpp:540).
          // Points to an ASMap binary file for ASN-aware outbound peer
          // grouping.  Relative paths are resolved at startup against the
          // network-specific datadir.  A bare `--asmap` with no value is
          // reserved for future embedded-data support; for now it is a no-op.
          if (value) config.asmapPath = value;
          break;
        case "proxy":
          // Bitcoin Core flag `-proxy=<ip:port>`. Default SOCKS5 proxy for
          // outbound connections. Plumbed into ProxyManager at startup; see
          // src/p2p/proxy.ts.
          if (value) config.proxy = value;
          break;
        case "onion":
          // Bitcoin Core flag `-onion=<ip:port>`. Dedicated SOCKS5 proxy for
          // .onion addresses, overriding `--proxy` for Tor traffic.
          if (value) config.onion = value;
          break;
        case "i2psam":
          // Bitcoin Core flag `-i2psam=<ip:port>`. I2P SAM v3.1 bridge
          // endpoint, enabling outbound `.b32.i2p` connections (and inbound
          // listen via STREAM ACCEPT) through the SAM session.
          if (value) config.i2psam = value;
          break;
        case "cjdnsreachable":
          // Bitcoin Core flag `-cjdnsreachable`. Opt-in to CJDNS (fc00::/8)
          // outbound connects (direct, no SOCKS5). Without this flag, CJDNS
          // peers are filtered out of the candidate set.
          if (value === undefined || value === "1" || value === "true") {
            config.cjdnsReachable = true;
          } else if (value === "0" || value === "false") {
            config.cjdnsReachable = false;
          }
          break;
        case "rpc-tls-cert":
        case "rpctlscert":
          // PEM-encoded TLS cert (or chain) for HTTPS RPC. Paired with
          // --rpc-tls-key. Both-or-neither is enforced at RPCServer
          // construct time (FIX-64).
          if (value) config.rpcTlsCert = value;
          break;
        case "rpc-tls-key":
        case "rpctlskey":
          // PEM-encoded private key for HTTPS RPC. Paired with
          // --rpc-tls-cert. See above.
          if (value) config.rpcTlsKey = value;
          break;
        case "password":
          // For wallet commands
          if (value) remainingArgs.push(`--password=${value}`);
          break;
        case "fee-rate":
          // For wallet send command
          if (value) remainingArgs.push(`--fee-rate=${value}`);
          break;
        case "help":
          command = "help";
          break;
        default:
          // Unknown flag, pass through
          break;
      }
    } else if (!foundCommand) {
      // First non-flag argument is the command
      command = arg;
      foundCommand = true;
    } else {
      // Additional non-flag arguments
      remainingArgs.push(arg);
    }
  }

  // Set network-specific defaults if not explicitly set
  if (!args.some((a) => a.startsWith("--rpc-port") || a.startsWith("--rpcport"))) {
    config.rpcPort = getDefaultRpcPort(config.network);
  }
  if (!args.some((a) => a.startsWith("--port") || a.startsWith("--p2p-port"))) {
    config.port = getDefaultP2PPort(config.network);
  }

  return { command, config, args: remainingArgs };
}

/**
 * Effective Core `-discover`: an explicit setting wins; otherwise on, except
 * that `-externalip` soft-sets it off (Core init.cpp:815
 * `SoftSetBoolArg("-discover", false)` when -externalip is given).
 */
export function resolveDiscover(config: Pick<NodeConfig, "externalIP" | "discover">): boolean {
  if (config.discover !== undefined) return config.discover;
  return !(config.externalIP && config.externalIP.length > 0);
}

/**
 * Parse a flag argument like --key=value or --key value.
 */
function parseFlag(arg: string): [string, string | undefined] {
  const withoutDashes = arg.slice(2);
  const eqIndex = withoutDashes.indexOf("=");

  if (eqIndex !== -1) {
    return [withoutDashes.slice(0, eqIndex), withoutDashes.slice(eqIndex + 1)];
  }

  return [withoutDashes, undefined];
}

/**
 * Load configuration from file, or create with defaults.
 *
 * @param datadir Data directory used both for default config-file lookup
 *   (`<datadir>/hotbuns.conf`) and to be created if missing.
 * @param confOverride Optional `--conf=<path>` override.  When set, the
 *   loader reads from that exact path instead of the default and ignores
 *   any `<datadir>/hotbuns.conf`.  Mirrors Bitcoin Core's `-conf` arg.
 */
export async function loadConfig(
  datadir: string,
  confOverride?: string
): Promise<Partial<NodeConfig>> {
  const configPath = confOverride
    ? path.isAbsolute(confOverride)
      ? confOverride
      : path.join(datadir, confOverride)
    : path.join(datadir, "hotbuns.conf");
  const config: Partial<NodeConfig> = {};

  // Ensure datadir exists
  await fs.promises.mkdir(datadir, { recursive: true });

  // Check if config file exists
  const file = Bun.file(configPath);
  if (await file.exists()) {
    const content = await file.text();
    const lines = content.split("\n");

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }

      const eqIndex = trimmed.indexOf("=");
      if (eqIndex === -1) {
        continue;
      }

      const key = trimmed.slice(0, eqIndex).trim();
      const value = trimmed.slice(eqIndex + 1).trim();

      switch (key) {
        case "network":
          if (value === "mainnet" || value === "testnet" || value === "testnet4" || value === "regtest") {
            config.network = value;
          }
          break;
        case "rpcport":
          config.rpcPort = parseInt(value, 10);
          break;
        case "rpcuser":
          config.rpcUser = value;
          break;
        case "rpcpassword":
          config.rpcPassword = value;
          break;
        case "maxoutbound":
          config.maxOutbound = parseInt(value, 10);
          config.maxOutboundExplicit = true;
          break;
        case "maxoutboundfullrelay":
          {
            const parsed = parseInt(value, 10);
            if (!Number.isNaN(parsed) && parsed >= 0) {
              config.maxOutboundFullRelay = parsed;
            }
          }
          break;
        case "maxconnections":
          config.maxConnections = parseInt(value, 10);
          break;
        case "bind":
          if (value) {
            config.bind = config.bind || [];
            config.bind.push(value);
          }
          break;
        case "listen":
          config.listen = value === "1" || value === "true";
          break;
        case "dnsseed":
          config.dnsSeed = !(value === "0" || value === "false");
          break;
        case "externalip":
          if (value) {
            config.externalIP = config.externalIP || [];
            for (const part of value.split(",")) {
              if (part.trim()) config.externalIP.push(part.trim());
            }
          }
          break;
        case "discover":
          config.discover = !(value === "0" || value === "false");
          break;
        case "port":
          config.port = parseInt(value, 10);
          break;
        case "metricsport":
          config.metricsPort = parseInt(value, 10);
          break;
        case "loglevel":
          if (
            value === "debug" ||
            value === "info" ||
            value === "warn" ||
            value === "error"
          ) {
            config.logLevel = value;
          }
          break;
        case "prune":
          const pruneVal = parseInt(value, 10);
          if (!isNaN(pruneVal) && pruneVal >= 0) {
            config.prune = pruneVal;
          }
          break;
        case "peerbloomfilters":
          config.peerBloomFilters = value === "1" || value === "true";
          break;
        case "maxmempool":
          const maxMempoolVal = parseInt(value, 10);
          if (!isNaN(maxMempoolVal) && maxMempoolVal > 0) {
            config.maxMempoolMB = maxMempoolVal;
          }
          break;
        case "dbcache":
          const dbcacheVal = parseInt(value, 10);
          if (!isNaN(dbcacheVal) && dbcacheVal > 0) {
            config.dbcacheMB = dbcacheVal;
          }
          break;
        case "daemon":
          config.daemon = value === "1" || value === "true";
          break;
        case "pid":
          if (value) config.pid = value;
          break;
        case "printtoconsole":
          config.printToConsole = value === "1" || value === "true";
          break;
        case "debug":
          // Comma-separated list or repeated keys; we accept either.
          config.debug = config.debug || [];
          config.debug.push(value);
          break;
        case "rest":
          config.rest = value === "1" || value === "true";
          break;
        case "restport":
          {
            const restPortVal = parseInt(value, 10);
            if (!isNaN(restPortVal) && restPortVal > 0) {
              config.restPort = restPortVal;
            }
          }
          break;
        case "fallbackfee":
          // Bitcoin Core `-fallbackfee=<amt>` in BTC/kvB; validated (and a bad
          // value refuses startup) in startNode via parseFallbackFee.
          config.fallbackfee = value ?? "";
          break;
        case "blockfilterindex":
          // Mirror CLI: 0/false = off; 1/true/basic = on.
          config.blockfilterindex =
            value === "1" || value === "true" || value === "basic";
          break;
        case "coinstatsindex":
          // Mirror CLI: 0/false = off; 1/true = on.
          config.coinstatsindex = value === "1" || value === "true";
          break;
        case "txindex":
          // Mirror CLI: 0/false = off; 1/true = on.
          config.txindex = value === "1" || value === "true";
          break;
        case "txospenderindex":
          // Mirror CLI: 0/false = off; 1/true = on.
          config.txospenderindex = value === "1" || value === "true";
          break;
        case "rpctlscert":
          if (value) config.rpcTlsCert = value;
          break;
        case "rpctlskey":
          if (value) config.rpcTlsKey = value;
          break;
      }
    }
  }

  return config;
}

/**
 * Save configuration to file.
 */
export async function saveConfig(
  datadir: string,
  config: Partial<NodeConfig>
): Promise<void> {
  const configPath = path.join(datadir, "hotbuns.conf");

  const lines: string[] = [
    "# hotbuns configuration file",
    "",
  ];

  if (config.network) lines.push(`network=${config.network}`);
  if (config.rpcPort) lines.push(`rpcport=${config.rpcPort}`);
  if (config.rpcUser) lines.push(`rpcuser=${config.rpcUser}`);
  if (config.rpcPassword) lines.push(`rpcpassword=${config.rpcPassword}`);
  if (config.maxOutbound) lines.push(`maxoutbound=${config.maxOutbound}`);
  if (config.maxOutboundFullRelay !== undefined) {
    lines.push(`maxoutboundfullrelay=${config.maxOutboundFullRelay}`);
  }
  if (config.maxConnections) lines.push(`maxconnections=${config.maxConnections}`);
  if (config.bind) {
    for (const b of config.bind) lines.push(`bind=${b}`);
  }
  if (config.listen !== undefined) lines.push(`listen=${config.listen ? "1" : "0"}`);
  if (config.port) lines.push(`port=${config.port}`);
  if (config.logLevel) lines.push(`loglevel=${config.logLevel}`);

  await Bun.write(configPath, lines.join("\n") + "\n");
}

/**
 * Get consensus parameters for a network.
 */
function getParams(network: string): ConsensusParams {
  switch (network) {
    case "testnet":
      return TESTNET;
    case "testnet4":
      return TESTNET4;
    case "regtest":
      return REGTEST;
    default:
      return MAINNET;
  }
}

/**
 * Running node state (for shutdown).
 */
interface NodeState {
  db: ChainDB;
  chainState: ChainStateManager;
  peerManager: PeerManager;
  rpcServer: RPCServer;
  /**
   * Optional read-only REST server. Constructed only when `--rest=1`
   * (default OFF, matches Bitcoin Core). Stopped during gracefulShutdown
   * before the RPC server.
   */
  restServer?: RESTServer;
  headerSync: HeaderSync;
  blockSync: BlockSync;
  feeEstimator: FeeEstimator;
  feeEstimatesPath: string;
  mempool: Mempool;
  datadir: string;
  pruneManager?: PruneManager;
  /**
   * Optional BIP-157/158 compact-block-filter index. Constructed only
   * when `--blockfilterindex=1`. Wired into BlockSync.connectBlock so
   * each connected block gets a filter + filter-header entry; surfaced
   * via the REST API at `/rest/blockfilter/<filtertype>/<hash>` and
   * `/rest/blockfilterheaders/<filtertype>/<count>/<hash>`.
   */
  filterIndex?: BlockFilterIndex;
  /**
   * Optional Tor/I2P proxy manager. Constructed only when `--proxy`,
   * `--onion`, or `--i2psam` is set. Closed during gracefulShutdown so
   * any active Tor hidden service (ADD_ONION) is torn down and SAM
   * sessions are released.
   */
  proxyManager?: ProxyManager;
  /**
   * Multi-wallet manager. Held on NodeState so gracefulShutdown can flush
   * every loaded wallet to disk (atomic + durable). Without this reference
   * the wallet was outside the persistence lifecycle entirely — block-connect
   * credits and new addresses were lost on every restart.
   */
  walletManager: WalletManager;
}

let runningNode: NodeState | null = null;

/**
 * Apply XOR deobfuscation (Bitcoin Core 28.0+) to a buffer in-place.
 */
function xorDeobfuscate(data: Buffer, fileOffset: number, key: Buffer): void {
  if (key.every((b) => b === 0)) return;
  for (let i = 0; i < data.length; i++) {
    data[i] ^= key[(fileOffset + i) % 8];
  }
}

/**
 * Detect the XOR obfuscation key used by Bitcoin Core 28.0+.
 * Returns 8-byte key (all zeros if no obfuscation).
 */
async function detectXorKey(blocksDir: string, expectedMagic: Buffer): Promise<Buffer> {
  const filePath = path.join(blocksDir, "blk00000.dat");
  const file = Bun.file(filePath);
  if (!(await file.exists())) return Buffer.alloc(8);

  const headerData = Buffer.from(await file.slice(0, 16).arrayBuffer());
  if (headerData.length < 16) return Buffer.alloc(8);

  // Check if plaintext
  if (headerData.subarray(0, 4).equals(expectedMagic)) return Buffer.alloc(8);

  // Derive key[0..4] from magic
  const key = Buffer.alloc(8);
  for (let i = 0; i < 4; i++) {
    key[i] = headerData[i] ^ expectedMagic[i];
  }

  // Derive key[4..8] from bytes at offset 12..16
  // After deobfuscation, offset 8..12 should be block version (01 00 00 00)
  // offset 8 uses key[0..4], offset 12 uses key[4..8]
  // offset 12..16 after deobfuscation should be prev_block_hash[0..4] = 00 00 00 00
  for (let i = 0; i < 4; i++) {
    key[4 + i] = headerData[12 + i]; // ^ 0x00
  }

  console.log(`Detected XOR obfuscation key: ${key.toString("hex")}`);
  return key;
}

/**
 * Import blocks from blk*.dat files or framed stdin.
 *
 * blk*.dat format: [4B magic LE][4B size LE][size bytes raw block] repeated
 * stdin framed format: [4B height LE][4B size LE][size bytes raw block] repeated
 */
async function runBlockImport(
  importPath: string,
  db: ChainDB,
  chainState: ChainStateManager,
  params: ConsensusParams,
): Promise<void> {
  const { deserializeBlock, deserializeBlockHeader, getBlockHash } = await import("../validation/block.js");
  const { BufferReader } = await import("../wire/serialization.js");

  // Every imported block runs the header + CheckBlock + connect pipeline
  // (acceptImportedBlock), so the importer needs the header index, loaded
  // from the datadir exactly as the node loads it for P2P sync. Core:
  // LoadExternalBlockFile -> AcceptBlock (validation.cpp).
  const headerSync = new HeaderSync(db, params);
  headerSync.setActiveTipProvider(() => chainState.getBestBlock());
  await headerSync.loadFromDB();
  // connectBlock's BIP-113 / BIP-68 time context reads the parent's MTP
  // through the header index first.
  chainState.setHeaderSync(headerSync);

  const bestBlock = chainState.getBestBlock();
  const startHeight = bestBlock.height;
  console.log(`Block import mode: starting from height ${startHeight}`);

  if (importPath === "-") {
    // Read framed format from stdin: [4B height LE][4B size LE][block data]
    await importFromStdin(startHeight, headerSync, chainState, params, deserializeBlock, BufferReader);
  } else {
    // Read from blk*.dat directory
    await importFromBlkFiles(importPath, headerSync, chainState, params, deserializeBlock, deserializeBlockHeader, getBlockHash, BufferReader);
  }
}

/**
 * Read blocks from stdin in framed format.
 */
async function importFromStdin(
  startHeight: number,
  headerSync: HeaderSync,
  chainState: ChainStateManager,
  params: ConsensusParams,
  deserializeBlock: (reader: any) => any,
  BufferReader: any,
): Promise<void> {
  let imported = 0;
  const importStart = Date.now();
  let batchStart = Date.now();

  console.log("Reading blocks from stdin (framed format)...");

  // Read stdin as a stream
  const stdin = Bun.stdin.stream();
  const reader = stdin.getReader();

  let buffer = Buffer.alloc(0);

  const readExact = async (n: number): Promise<Buffer | null> => {
    while (buffer.length < n) {
      const { done, value } = await reader.read();
      if (done) return null;
      buffer = Buffer.concat([buffer, Buffer.from(value)]);
    }
    const result = buffer.subarray(0, n);
    buffer = buffer.subarray(n);
    return Buffer.from(result);
  };

  while (true) {
    // Read frame header
    const frameHeader = await readExact(8);
    if (!frameHeader) break;

    const frameHeight = frameHeader.readUInt32LE(0);
    const frameSize = frameHeader.readUInt32LE(4);

    if (frameSize === 0 || frameSize > 4_000_000) {
      console.error(`Invalid frame size ${frameSize} at height ${frameHeight}`);
      break;
    }

    // Skip blocks we already have
    if (frameHeight <= startHeight) {
      const skipData = await readExact(frameSize);
      if (!skipData) break;
      continue;
    }

    // Read block data
    const blockData = await readExact(frameSize);
    if (!blockData) break;

    let block;
    try {
      block = deserializeBlock(new BufferReader(blockData));
    } catch (e: any) {
      console.error(`Block decode failed at height ${frameHeight}: ${e.message}`);
      break;
    }

    const result = await acceptImportedBlock(block, frameHeight, headerSync, chainState, params);
    if (!result.ok) {
      console.error(`Block validation failed at height ${frameHeight}: ${result.reason}`);
      break;
    }

    imported++;

    if (imported % 1000 === 0) {
      const elapsed = (Date.now() - batchStart) / 1000;
      const bps = 1000 / elapsed;
      const totalElapsed = (Date.now() - importStart) / 1000;
      console.log(
        `Import progress: height ${frameHeight} (${imported} blocks, ${bps.toFixed(0)} blocks/sec, ${(bps * 60).toFixed(0)} blocks/min, elapsed ${totalElapsed.toFixed(1)}s)`,
      );
      batchStart = Date.now();
    }
  }

  const totalElapsed = (Date.now() - importStart) / 1000;
  if (imported > 0) {
    const bps = imported / totalElapsed;
    console.log(
      `Import complete: ${imported} blocks in ${totalElapsed.toFixed(1)}s (${bps.toFixed(0)} blocks/sec, ${(bps * 60).toFixed(0)} blocks/min)`,
    );
  }
}

/**
 * Read blocks from blk*.dat files.
 *
 * Scans all files to index every block by its parent, then connects forward
 * from the active tip: at each step the children of the tip, in file order,
 * go through acceptImportedBlock and the first that passes is connected.
 * Core LoadExternalBlockFile likewise places each block by hashPrevBlock
 * (out-of-order blocks wait for their parent), not by a height the node has
 * not validated yet. This used to look blocks up through the height index
 * above the tip, which ChainStateManager.load() rolls back to the tip, so the
 * importer found nothing to import on any loaded datadir.
 */
async function importFromBlkFiles(
  blocksDir: string,
  headerSync: HeaderSync,
  chainState: ChainStateManager,
  params: ConsensusParams,
  deserializeBlock: (reader: any) => any,
  deserializeBlockHeader: (reader: any) => any,
  getBlockHash: (header: any) => Buffer,
  BufferReader: any,
): Promise<void> {
  const magic = Buffer.alloc(4);
  magic.writeUInt32LE(params.networkMagic, 0);

  console.log(`Scanning blk*.dat files in ${blocksDir} ...`);

  // Detect XOR obfuscation key (Bitcoin Core 28.0+)
  const xorKey = await detectXorKey(blocksDir, magic);

  // Build parent hash -> [(fileNum, offset, size)] index, children in file order
  const children = new Map<string, { fileNum: number; offset: number; size: number }[]>();
  let indexed = 0;
  let fileNum = 0;

  while (true) {
    const filePath = path.join(blocksDir, `blk${String(fileNum).padStart(5, "0")}.dat`);
    const file = Bun.file(filePath);
    if (!(await file.exists())) break;

    const fileData = Buffer.from(await file.arrayBuffer());
    let pos = 0;
    let blocksInFile = 0;

    while (pos + 8 <= fileData.length) {
      // Read and deobfuscate magic + size
      const hdr = Buffer.from(fileData.subarray(pos, pos + 8));
      xorDeobfuscate(hdr, pos, xorKey);

      if (hdr[0] === 0 && hdr[1] === 0 && hdr[2] === 0 && hdr[3] === 0) {
        break;
      }

      if (!hdr.subarray(0, 4).equals(magic)) {
        console.warn(`Bad magic at blk${String(fileNum).padStart(5, "0")}.dat offset ${pos}, skipping`);
        break;
      }

      const size = hdr.readUInt32LE(4);
      if (size === 0 || size > 4_000_000) {
        console.warn(`Invalid block size ${size} at blk${String(fileNum).padStart(5, "0")}.dat offset ${pos}`);
        break;
      }

      const blockOffset = pos + 8;

      // Read and deobfuscate 80-byte header to get hash
      const headerBuf = Buffer.from(fileData.subarray(blockOffset, blockOffset + 80));
      xorDeobfuscate(headerBuf, blockOffset, xorKey);
      const header = deserializeBlockHeader(new BufferReader(headerBuf));
      const parentHex = Buffer.from(header.prevBlock).toString("hex");
      const kids = children.get(parentHex);
      const loc = { fileNum, offset: blockOffset, size };
      if (kids) kids.push(loc);
      else children.set(parentHex, [loc]);
      indexed++;

      blocksInFile++;
      pos = blockOffset + size;
    }

    console.log(`Scanned blk${String(fileNum).padStart(5, "0")}.dat: ${blocksInFile} blocks (total: ${indexed})`);
    fileNum++;
  }

  if (fileNum === 0) {
    console.error(`No blk*.dat files found in ${blocksDir}`);
    return;
  }

  console.log(`Block index built: ${indexed} blocks from ${fileNum} files`);

  // Cache file data for reading blocks (keep last 2 files in memory)
  const fileCache = new Map<number, Buffer>();

  const readBlock = async (loc: { fileNum: number; offset: number; size: number }) => {
    let data = fileCache.get(loc.fileNum);
    if (!data) {
      const filePath = path.join(blocksDir, `blk${String(loc.fileNum).padStart(5, "0")}.dat`);
      data = Buffer.from(await Bun.file(filePath).arrayBuffer());
      // Keep cache bounded
      if (fileCache.size >= 2) {
        const firstKey = fileCache.keys().next().value;
        if (firstKey !== undefined) fileCache.delete(firstKey);
      }
      fileCache.set(loc.fileNum, data);
    }
    return data.subarray(loc.offset, loc.offset + loc.size);
  };

  // Connect forward from the active tip, one child of the tip at a time.
  let imported = 0;
  const importStart = Date.now();
  let batchStart = Date.now();

  outer: while (true) {
    const tip = chainState.getBestBlock();
    const tipHex = Buffer.from(tip.hash).toString("hex");
    const kids = children.get(tipHex) ?? [];
    if (kids.length === 0) {
      console.log(`No block in the files extends tip height ${tip.height}. Imported ${imported} blocks.`);
      break;
    }

    for (const loc of kids) {
      const blockData = Buffer.from(await readBlock(loc));
      xorDeobfuscate(blockData, loc.offset, xorKey);
      let block;
      try {
        block = deserializeBlock(new BufferReader(blockData));
      } catch (e: any) {
        console.error(`Block decode failed at blk${String(loc.fileNum).padStart(5, "0")}.dat offset ${loc.offset}: ${e.message}`);
        continue;
      }
      const result = await acceptImportedBlock(block, null, headerSync, chainState, params);
      if (!result.ok) {
        console.error(
          `Block validation failed at height ${tip.height + 1} ` +
            `(${Buffer.from(getBlockHash(block.header)).reverse().toString("hex")}): ${result.reason}`,
        );
        continue;
      }

      imported++;
      if (imported % 1000 === 0) {
        const elapsed = (Date.now() - batchStart) / 1000;
        const bps = 1000 / elapsed;
        const totalElapsed = (Date.now() - importStart) / 1000;
        console.log(
          `Import progress: height ${result.height} (${imported} blocks, ${bps.toFixed(0)} blocks/sec, ${(bps * 60).toFixed(0)} blocks/min, elapsed ${totalElapsed.toFixed(1)}s)`,
        );
        batchStart = Date.now();
      }
      continue outer;
    }

    // Every child of the tip failed: stop with the tip unchanged.
    console.error(`No valid block in the files extends tip height ${tip.height}. Imported ${imported} blocks.`);
    break;
  }

  const totalElapsed = (Date.now() - importStart) / 1000;
  if (imported > 0) {
    const bps = imported / totalElapsed;
    console.log(
      `Import complete: ${imported} blocks in ${totalElapsed.toFixed(1)}s (${bps.toFixed(0)} blocks/sec, ${(bps * 60).toFixed(0)} blocks/min)`,
    );
  }
}

/**
 * Load a Bitcoin Core-format UTXO snapshot file (assumeutxo).
 *
 * Delegates to ChainstateManager.loadSnapshot, which:
 *   - Parses the SnapshotMetadata header (5-byte magic + version + network
 *     magic + base blockhash + coins count) — see src/chain/snapshot.ts.
 *   - Iterates each per-txid group (txid + CompactSize count + per-coin
 *     compressed entries) and writes uncompressed UTXOEntry rows into the
 *     local LevelDB.
 *   - Verifies the loaded set by recomputing HASH_SERIALIZED and comparing
 *     against the consensus-hardcoded value in `params.assumeutxo`.
 *
 * After load, tip + block index are stitched up so subsequent IBD only
 * needs to download blocks above the snapshot height.
 */
async function runSnapshotLoad(
  snapshotPath: string,
  db: ChainDB,
  chainState: ChainStateManager,
  params: ConsensusParams,
): Promise<import("../chain/snapshot.js").LoadSnapshotResult> {
  console.log(`Loading Core-format UTXO snapshot: ${snapshotPath}`);

  const manager = new ChainstateManager(db, params);
  // Startup load: nothing else writes the store yet, so the import may
  // displace the rows above the UTXO prefix (ChainDB.prepareSortedBulkLoad).
  const result = await manager.loadSnapshot(snapshotPath, undefined, {
    isolateBulkLoad: true,
  });

  console.log(`Loaded ${result.coinsLoaded} coins`);
  console.log(`  Base height: ${result.baseHeight}`);
  console.log(
    `  Base block:  ${Buffer.from(result.baseBlockHash).reverse().toString("hex")}`
  );

  // Stitch chain tip + block index so subsequent startup uses the
  // snapshot baseline as the active tip. Prefer the campaign/chainparams
  // 80-byte base header when present — a dummy all-zero header cannot
  // parent post-snapshot `headers` (bad-diffbits). chainWork is seeded to
  // the fixture value or nMinimumChainWork (NOT 0): a 0 here would make
  // the snapshot tip lose every reorg comparison. HeaderSync.loadFromDB
  // / adoptChainTipAsBestHeader then leave m_best_header on this base
  // (Core AddToBlockIndex).
  const au = getAssumeutxoData(params, result.baseBlockHash);
  const headerBuf =
    au?.baseHeader && au.baseHeader.length >= 80
      ? au.baseHeader
      : Buffer.alloc(80);
  const chainWork =
    au?.chainWork && au.chainWork > 0n
      ? au.chainWork
      : params.nMinimumChainWork;

  await db.putChainState({
    bestBlockHash: result.baseBlockHash,
    bestHeight: result.baseHeight,
    totalWork: chainWork,
  });

  await db.putBlockIndex(result.baseBlockHash, {
    height: result.baseHeight,
    header: headerBuf,
    nTx: 0,
    status:
      BlockStatus.HEADER_VALID | BlockStatus.TXS_VALID | BlockStatus.HAVE_DATA,
    dataPos: 0,
  });
  await db.putChainWork(result.baseBlockHash, chainWork);
  await recordSnapshotOrigin(db, result.baseBlockHash, result.baseHeight);
  if (au) {
    const nTails = await persistAssumeutxoTailHeaders(db, au);
    if (nTails > 0) {
      console.log(
        `[assumeutxo] persisted ${nTails} base_tail_headers below height ${result.baseHeight}`,
      );
    }
  }

  console.log(
    `Snapshot load complete. Chain tip: height ${result.baseHeight}, hash ` +
      Buffer.from(result.baseBlockHash).reverse().toString("hex")
  );
  return result;
}

/**
 * Daemonize: re-exec self with stdio detached and `--internal-daemon-child`,
 * then exit the parent.  Bun has no POSIX `daemon(3)`; this mirrors the
 * essential behaviour (background, no controlling tty, parent returns
 * immediately) using `Bun.spawn`.
 *
 * Reference: bitcoin-core/src/init.cpp -daemon path → `util::ForkDaemon`.
 */
function daemonizeAndExit(originalArgv: string[]): never {
  // Strip out the `--daemon` token (or the `=true`/`=1` form) and add
  // `--internal-daemon-child` so the child knows not to fork again.
  const childArgs = originalArgv
    .slice(2)
    .filter((arg) => {
      if (arg === "--daemon") return false;
      if (arg.startsWith("--daemon=")) return false;
      return true;
    });
  childArgs.push("--internal-daemon-child");

  // Use the same bun executable that's running the parent.
  const bunExe = process.execPath;
  const scriptPath = originalArgv[1];

  const child = Bun.spawn([bunExe, "run", scriptPath, ...childArgs], {
    stdio: ["ignore", "ignore", "ignore"],
    // Detach so child outlives the parent.
    cwd: process.cwd(),
    env: process.env as Record<string, string>,
  });
  // Allow the parent to exit without waiting on the child.
  child.unref?.();
  console.log(`hotbuns daemonized as pid ${child.pid}`);
  process.exit(0);
}

/**
 * Write the PID of this process to `pidPath`.  Best-effort: a write
 * failure is logged but does not abort startup.  Mirrors Core's
 * `CreatePidFile` (init.cpp).
 */
async function writePidFile(pidPath: string): Promise<void> {
  try {
    await fs.promises.writeFile(pidPath, `${process.pid}\n`, { flag: "w" });
  } catch (e) {
    console.error(`Failed to write PID file ${pidPath}:`, (e as Error).message);
  }
}

/**
 * Remove the PID file written by {@link writePidFile}, if any.  Best-effort.
 */
function removePidFileSync(pidPath: string | null): void {
  if (!pidPath) return;
  try {
    fs.unlinkSync(pidPath);
  } catch {
    // file may already be gone; ignore.
  }
}

/** Track the active PID-file path for shutdown cleanup. */
let activePidPath: string | null = null;

/**
 * Start the hotbuns node.
 */
async function startNode(config: NodeConfig): Promise<void> {
  // If `--daemon` and we're not already the spawned child, fork+exit.
  if (config.daemon && !config.internalDaemonChild) {
    daemonizeAndExit(Bun.argv);
  }

  console.log("hotbuns v0.1.0 starting...");

  // Env-var form of the assume-valid disable knob (CLI `--noassumevalid` /
  // `--assumevalid=0` sets config.noAssumeValid directly). Honored here so the
  // mainnet-replay harness can flip it without editing argv.
  const envAssumeValid = process.env.HOTBUNS_ASSUMEVALID;
  const disableAV =
    config.noAssumeValid === true ||
    envAssumeValid === "0" ||
    envAssumeValid === "false";
  const baseParams = disableAV
    ? disableAssumeValid(getParams(config.network))
    : getParams(config.network);
  if (disableAV) {
    console.log(
      "assumevalid DISABLED (--assumevalid=0): verifying ALL scripts from genesis",
    );
  }

  // 1. Load or create config file (honors --conf override).
  const fileConfig = await loadConfig(config.datadir, config.conf);
  const mergedConfig = { ...config, ...fileConfig };
  // Restore daemon-related flags from the CLI argv — file config should
  // never be allowed to silently un-set the user's intent on these.
  mergedConfig.daemon = config.daemon;
  mergedConfig.internalDaemonChild = config.internalDaemonChild;
  if (config.debug) mergedConfig.debug = config.debug;
  if (config.printToConsole !== undefined) {
    mergedConfig.printToConsole = config.printToConsole;
  }
  if (config.pid !== undefined) mergedConfig.pid = config.pid;
  if (config.readyFd !== undefined) mergedConfig.readyFd = config.readyFd;
  // Core: the command line overrides the config file.
  if (config.fallbackfee !== undefined) mergedConfig.fallbackfee = config.fallbackfee;
  if (config.maxOutboundExplicit) {
    mergedConfig.maxOutbound = config.maxOutbound;
    mergedConfig.maxOutboundExplicit = true;
  }
  if (config.maxOutboundFullRelay !== undefined) {
    mergedConfig.maxOutboundFullRelay = config.maxOutboundFullRelay;
  }

  // Core CWallet::Create: an amount ParseMoney refuses is an init error.
  let fallbackFeeSatKvB: number;
  try {
    const ff = parseFallbackFee(mergedConfig.fallbackfee);
    fallbackFeeSatKvB = ff.satKvB;
    if (ff.warning) console.warn(`Warning: ${ff.warning}`);
  } catch (e) {
    console.error(`Error: ${(e as Error).message}`);
    process.exit(1);
  }

  // 1b. Initialize the process-wide logger from the merged config.
  const logger = new Logger({
    level: mergedConfig.logLevel,
    debugCategories: mergedConfig.debug,
    printToConsole: mergedConfig.printToConsole,
  });
  setLogger(logger);

  // 1c. Write PID file (default <datadir>/hotbuns.pid).  Empty string
  // disables the PID file (matches Core's `-pid=` empty arg).
  const pidPath =
    mergedConfig.pid === ""
      ? null
      : mergedConfig.pid && path.isAbsolute(mergedConfig.pid)
        ? mergedConfig.pid
        : mergedConfig.pid
          ? path.join(mergedConfig.datadir, mergedConfig.pid)
          : path.join(mergedConfig.datadir, "hotbuns.pid");
  if (pidPath) {
    await fs.promises.mkdir(mergedConfig.datadir, { recursive: true });
    await writePidFile(pidPath);
    activePidPath = pidPath;
  }

  // 1d. SIGHUP handler — reopens the log file so external rotators can
  //     move it out of the way.  No-op when the logger is console-only.
  process.on("SIGHUP", () => {
    console.log("Received SIGHUP, reopening log file...");
    logger.reopenLog();
  });

  // BIP-35 / BIP-111: when peerBloomFilters is enabled, we OR NODE_BLOOM
  // (=4) into the advertised services word.  This is the single source of
  // truth gate that the BIP-35 mempool handler below checks before honoring
  // an inbound `mempool` request.  Mirrors Bitcoin Core net.cpp Init:
  // `nLocalServices |= NODE_BLOOM;` (gated on -peerbloomfilters, default
  // false in Core per net_processing.h DEFAULT_PEERBLOOMFILTERS).
  const NODE_BLOOM_BIT = 4n;
  // BIP-157: when --blockfilterindex=1 is set AND the index is fully
  // wired below, we OR NODE_COMPACT_FILTERS (=0x40, bit 6) into the
  // advertised services word.  Mirrors Core init.cpp's
  // `services |= NODE_COMPACT_FILTERS` gated on `g_compact_filter_index`
  // (bitcoin-core/src/init.cpp).  CRITICAL: only advertise when we will
  // actually serve — otherwise SPV peers would route filter-requests to
  // us and time out.  The dispatch wire-up in FIX-85 (manager.ts +
  // peer.ts) is the matching service-side; flipping this bit without
  // wiring those dispatch arms would advertise a service we do not honor.
  const NODE_COMPACT_FILTERS_BIT = 64n;
  let paramsServices = baseParams.services;
  if (mergedConfig.peerBloomFilters) {
    paramsServices |= NODE_BLOOM_BIT;
  }
  if (mergedConfig.blockfilterindex) {
    paramsServices |= NODE_COMPACT_FILTERS_BIT;
  }
  const params: import("../consensus/params.js").ConsensusParams =
    paramsServices === baseParams.services
      ? baseParams
      : { ...baseParams, services: paramsServices };

  // 1c. Campaign-only assumeutxo entries (HASHHOG_CAMPAIGN_ASSUMEUTXO). A
  // single getenv when unset — bit-identical to before this call existed.
  // See receipts/CAMPAIGN-SNAPSHOT-TABLE-SPEC.md.
  await loadCampaignAssumeutxo(params);

  // 2. Open the database
  const dbPath = path.join(mergedConfig.datadir, "blocks.db");
  const db = new ChainDB(dbPath);
  await db.open();

  // 2-mig. Reconcile every block index nTx against this node's OWN state:
  // count from a held body, keep a value this node validated, reset anything
  // else to Core's 0 ("block data not available"). Replaces the former
  // migrateNTxBackfill, which asked the live Bitcoin Core for nTx and wrote
  // its answers into this index (R3). Idempotent; never fatal.
  try {
    const t0 = Date.now();
    const bases = new Set(params.assumeutxo ? [...params.assumeutxo.keys()] : []);
    const r = await reconcileNTxProvenanceOnce(db, bases);
    if (r === null) {
      console.log("[nTx-provenance] already reconciled on this datadir (marker present), skipped");
    } else {
      console.log(
      `[nTx-provenance] scanned ${r.scanned} index entries in ${Date.now() - t0}ms: ` +
        `${r.keptValidated} kept (validated here, body not retained), ` +
        `${r.recounted} recounted from local bodies (${r.corrected} corrected), ` +
        `${r.filled} filled from local bodies, ${r.reset} reset to 0 ` +
        `(no local body, not validated here), ${r.unreadable} unreadable`,
      );
    }
  } catch (e) {
    console.warn("[nTx-provenance] reconcile failed:", (e as Error)?.message);
  }

  // 2a. Construct PruneManager when `-prune=<n>` is set.
  //
  // Semantics mirror Bitcoin Core (init.cpp:524 + blockmanager_args.cpp:18):
  //   --prune=0      → disabled (no PruneManager constructed)
  //   --prune=1      → manual mode: RPC `pruneblockchain` works, no auto-prune
  //   --prune=N≥550  → auto-prune target N MiB
  //
  // The PruneManager's internal `pruneTarget` is in BYTES, not MiB.  The
  // CLI value is MiB and gets converted here.  `--prune=1` becomes the
  // sentinel `PRUNE_TARGET_MANUAL`.
  //
  // BlockSync's post-connect hook calls `pruneManager.maybePrune(height)`
  // which is a no-op when `isAutomaticPruning() === false`, so the same
  // wiring works for both manual and auto modes.
  let pruneManager: PruneManager | undefined;
  if (mergedConfig.prune !== undefined && mergedConfig.prune > 0) {
    const pruneTargetBytes =
      mergedConfig.prune === 1
        ? PRUNE_TARGET_MANUAL
        : mergedConfig.prune * 1024 * 1024;
    pruneManager = new PruneManager(db, mergedConfig.datadir, pruneTargetBytes);
    await pruneManager.init();
    console.log(
      `[prune] enabled (mode=${
        mergedConfig.prune === 1 ? "manual" : "auto"
      }, target=${
        mergedConfig.prune === 1 ? "RPC-only" : `${mergedConfig.prune} MiB`
      })`
    );
  }

  // Resolve dbcache → bytes once for all UTXOManager construction sites.
  // Bitcoin Core init.cpp default is 450 MiB; hotbuns historical default is
  // 512 MiB (kept for test-fixture stability).
  const cacheBytes = (mergedConfig.dbcacheMB ?? 512) * 1024 * 1024;

  // 3. Load chain state from DB
  const chainState = new ChainStateManager(db, params, cacheBytes);
  await chainState.load();

  // Tip-change notifier backing the wait-family RPCs (waitfornewblock /
  // waitforblock / waitforblockheight).  Wired BEFORE BlockSync starts
  // connecting so every tip advance (IBD + post-IBD connect, submitblock /
  // generate, both halves of a reorg) pulses it.  The RPC server reaches the
  // same instance through chainState.getTipNotifier().  Core analogue:
  // KernelNotifications::blockTip / Mining::waitTipChanged (rpc/blockchain.cpp).
  const tipNotifier = new TipNotifier();
  chainState.setTipNotifier(tipNotifier);

  // 4. Initialize UTXO manager, mempool, fee estimator
  const utxo = chainState.getUTXOManager();
  const mempool = new Mempool(utxo, params, mempoolMaxBytes(mergedConfig));
  const feeEstimator = new FeeEstimator(mempool);

  // Load persisted fee estimates
  const feeEstimatesPath = path.join(mergedConfig.datadir, "fee_estimates.json");
  try {
    const feeData = await Bun.file(feeEstimatesPath).arrayBuffer();
    feeEstimator.loadState(Buffer.from(feeData));
    console.log(`Loaded fee estimates from ${feeEstimatesPath}`);
  } catch {
    // No saved state or invalid data, use defaults
  }

  // Set tip height.  NOTE: `bestBlock` and the mempool tip height are
  // (re-)assigned AFTER the optional `--load-snapshot` block below, because
  // a snapshot bootstrap moves the chain tip from genesis to the snapshot
  // base height (944183 for the mainnet assumeUTXO snapshot) and every
  // downstream consumer — peerManager's advertised bestHeight, the mempool
  // tip, and the RPC's getblockcount — must observe the post-snapshot tip,
  // not the genesis tip loaded by `chainState.load()` above.
  let bestBlock = chainState.getBestBlock();
  mempool.setTipHeight(bestBlock.height);

  // 4b. Block import mode (--import-blocks)
  if (mergedConfig.importBlocks) {
    await runBlockImport(mergedConfig.importBlocks, db, chainState, params);
    await utxo.flush();
    await db.close();
    return;
  }

  // 4c. UTXO snapshot load mode (--load-snapshot=<core-format-file>)
  // Bitcoin Core's assumeUTXO loads the snapshot and KEEPS RUNNING: it
  // forward-syncs the snapshot tip to the network tip (and background-validates
  // from genesis).  Treating --load-snapshot as load-and-exit left the node
  // stuck at the snapshot height — the Phase B re-validation FAIL.  Fall through
  // to header sync (section 5) + peer manager (section 6) so the node validates
  // forward to the chain tip instead of closing the DB and exiting.
  let snapshotLoadResult: import("../chain/snapshot.js").LoadSnapshotResult | null = null;
  if (mergedConfig.loadSnapshot) {
    snapshotLoadResult = await runSnapshotLoad(mergedConfig.loadSnapshot, db, chainState, params);

    // ── Adopt the snapshot base as the active chain tip ──
    //
    // `runSnapshotLoad` writes the snapshot UTXO set + the snapshot-base tip
    // into the DB (`db.putChainState`), but the in-memory `chainState` that
    // the whole node runs against was already initialised from the (fresh,
    // genesis) DB at `chainState.load()` above.  Without re-loading it here,
    // the node keeps an in-memory tip of height 0: RPC `getblockcount`
    // returns 0, the peer manager advertises bestHeight 0, and the
    // BlockSync reorg gate (sync/blocks.ts: `getBestBlock().height > 0`)
    // misfires on the first forward-sync block — the exact "imports the
    // snapshot but comes up at height 0" failure.
    //
    // Re-loading from the DB makes the in-memory chainstate authoritative-
    // consistent with the just-written snapshot tip and, via
    // UTXOManager.reconcileBestBlock (invoked inside load()), re-points the
    // UTXO view's best-block pointer to the snapshot base so the
    // `view-out-of-sync` gate has the correct baseline for block 944184+.
    //
    // This mirrors the working references: blockbrew loads the snapshot
    // BEFORE constructing its ChainManager so the manager reads the
    // snapshot tip from the DB (cmd/blockbrew/main.go:785 → 802), and
    // rustoshi re-points its local best_hash/best_height after snapshot
    // activation so the post-snapshot ChainState/HeaderSync/BlockDownloader
    // constructors observe the snapshot tip rather than genesis
    // (rustoshi/src/main.rs:1971-1975).
    await chainState.load();
    bestBlock = chainState.getBestBlock();
    mempool.setTipHeight(bestBlock.height);
    if (
      snapshotLoadResult?.hashSerialized &&
      snapshotLoadResult.txouts !== undefined &&
      snapshotLoadResult.transactions !== undefined &&
      snapshotLoadResult.bogosize !== undefined &&
      snapshotLoadResult.totalAmount !== undefined
    ) {
      chainState.setCachedTxOutSet({
        height: snapshotLoadResult.baseHeight,
        bestBlock: snapshotLoadResult.baseBlockHash,
        hashSerialized: snapshotLoadResult.hashSerialized,
        txouts: snapshotLoadResult.txouts,
        transactions: snapshotLoadResult.transactions,
        bogosize: snapshotLoadResult.bogosize,
        totalAmount: snapshotLoadResult.totalAmount,
      });
    }

    console.log(
      `Snapshot adopted as chain tip: height ${bestBlock.height}, hash ` +
        `${Buffer.from(bestBlock.hash).reverse().toString("hex")} — ` +
        `header pointer at the snapshot base, then forward-syncing block bodies ${bestBlock.height + 1}+.`
    );
  }

  // 5. Initialize header sync
  const headerSync = new HeaderSync(db, params);
  // Anti-DoS header threshold is measured from the ACTIVE tip (Core
  // GetAntiDoSWorkThreshold uses ActiveChain().Tip()).
  headerSync.setActiveTipProvider(() => chainState.getBestBlock());
  await headerSync.loadFromDB();
  // Snapshot-first boot: AddToBlockIndex must leave m_best_header on the
  // loaded base before any peer headers arrive. loadFromDB reconstructs
  // a disconnected BLOCK_INDEX entry; adopt is the in-process pin (and
  // persists HEADER_TIP for the next restart). Only on this path — a
  // normal headers-ahead boot must not reseat the pointer onto the
  // validated tip.
  if (mergedConfig.loadSnapshot && bestBlock.height > 0) {
    await headerSync.adoptChainTipAsBestHeader(bestBlock.hash, bestBlock.height);
  }

  // 5a. Active-chain time source (BIP-113 / BIP-68).  Core's
  // CheckFinalTxAtTip / CalculateLockPointsAtTip / CalculateSequenceLocks
  // read the ACTIVE tip (m_chain.Tip()) and, per coin, its ancestor's MTP.
  // Until 2026-10-05 neither of these was ever wired outside tests: the
  // mempool's tipMTP stayed 0 (every time-locked nLockTime tx and every
  // time-type relative lock refused) and ChainStateManager.connectBlock
  // (generateblock fallback, dumptxoutset re-apply, chain-state reorganize)
  // used the block's OWN timestamp as prevMTP and coin MTP 0.  Both read on
  // demand from the active tip, so connect / disconnect / invalidateblock /
  // reorg need no separate update hook.
  chainState.setHeaderSync(headerSync);
  mempool.setChainMTPProvider({
    tipMTP: () => chainState.getTipMedianTimePast(),
    coinMTP: (coinHeight: number) => chainState.getCoinMedianTimePastAtTip(coinHeight),
  });

  // 5b. (was 4a-bis; moved after 5a so replayed time-locked txs see the
  // real active-tip MTP) Restore persisted mempool from <datadir>/mempool.dat (if any).
  // Mirrors Bitcoin Core's `LoadMempool` call from init.cpp's `ImportBlocks`
  // path: each tx is replayed through `acceptToMemoryPool`, so a stale
  // dump never bypasses tightened relay rules.  Skipped silently on the
  // one-shot import paths below — those exits do not run a node.
  if (!mergedConfig.importBlocks && !mergedConfig.loadSnapshot) {
    try {
      const loaded = await loadMempool(mempool, mergedConfig.datadir);
      if (loaded.succeeded + loaded.failed + loaded.expired > 0) {
        console.log(
          `[mempool] Loaded ${loaded.succeeded} txs (${loaded.failed} failed, ` +
            `${loaded.expired} expired, ${loaded.unbroadcast} unbroadcast) from mempool.dat`
        );
      }
    } catch (e) {
      console.error("[mempool] Load skipped:", (e as Error).message);
    }
  }


  // 6. Start peer manager (DNS seed resolution, connect to peers)
  // BIP-159: when prune mode is on, PeerManager OR's NODE_NETWORK_LIMITED
  // (1<<10 = 0x400) into the advertised services bitfield.  Mirrors Core's
  // `init.cpp` (`nLocalServices |= NODE_NETWORK_LIMITED` when IsPruneMode).
  // Without this wire-up the bit was never advertised even with --prune>0,
  // causing peers to request blocks below the prune horizon and disconnect.
  // Resolve asmap path.  Mirrors Bitcoin Core init.cpp:1590-1592:
  // relative paths are resolved against the network-specific datadir.
  let resolvedAsmapPath: string | null = null;
  if (mergedConfig.asmapPath) {
    resolvedAsmapPath = path.isAbsolute(mergedConfig.asmapPath)
      ? mergedConfig.asmapPath
      : path.join(mergedConfig.datadir, mergedConfig.asmapPath);
    console.log(`Loading asmap from: ${resolvedAsmapPath}`);
  }

  // 6a. Build proxy configuration from --proxy / --onion / --i2psam flags
  // and instantiate ProxyManager. Mirrors Bitcoin Core init.cpp's
  // SetProxy(NET_*, ...) wiring under -proxy/-onion/-i2psam. When no
  // proxy flag is set, proxyManager is null and PeerManager falls back
  // to direct Bun.connect for clearnet (existing behavior).
  let proxyManager: ProxyManager | null = null;
  const parseHostPort = (s: string): SocksProxyConfig | null => {
    // Accept "host:port"; bracketed IPv6 like "[::1]:9050" supported.
    const m = s.match(/^\[([^\]]+)\]:(\d+)$/) || s.match(/^([^:]+):(\d+)$/);
    if (!m) return null;
    const port = parseInt(m[2], 10);
    if (isNaN(port) || port <= 0 || port > 65535) return null;
    return { host: m[1], port };
  };
  if (mergedConfig.proxy || mergedConfig.onion || mergedConfig.i2psam) {
    const proxyCfg: MultiProxyConfig = { streamIsolation: true };
    if (mergedConfig.proxy) {
      const p = parseHostPort(mergedConfig.proxy);
      if (!p) {
        console.error(`Error: --proxy must be host:port (got '${mergedConfig.proxy}')`);
        process.exit(1);
      }
      proxyCfg.proxy = p;
    }
    if (mergedConfig.onion) {
      const p = parseHostPort(mergedConfig.onion);
      if (!p) {
        console.error(`Error: --onion must be host:port (got '${mergedConfig.onion}')`);
        process.exit(1);
      }
      proxyCfg.onionProxy = p;
    }
    if (mergedConfig.i2psam) {
      const p = parseHostPort(mergedConfig.i2psam);
      if (!p) {
        console.error(`Error: --i2psam must be host:port (got '${mergedConfig.i2psam}')`);
        process.exit(1);
      }
      proxyCfg.i2pSam = { host: p.host, port: p.port, transient: true };
    }
    proxyManager = new ProxyManager(proxyCfg);
    try {
      await proxyManager.initialize();
      if (proxyCfg.proxy)
        console.log(`P2P: clearnet proxy ${proxyCfg.proxy.host}:${proxyCfg.proxy.port}`);
      if (proxyCfg.onionProxy)
        console.log(`P2P: .onion proxy ${proxyCfg.onionProxy.host}:${proxyCfg.onionProxy.port}`);
      if (proxyCfg.i2pSam)
        console.log(`P2P: I2P SAM ${proxyCfg.i2pSam.host}:${proxyCfg.i2pSam.port}`);
    } catch (err) {
      console.error("P2P: ProxyManager initialize failed:", (err as Error).message);
      // Don't abort — leave proxyManager unusable, fall back to clearnet only
      proxyManager = null;
    }
  }

  const outboundLimits = resolvePeerManagerOutboundLimits(mergedConfig);
  const maxConnections = mergedConfig.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
  const maxInbound = Math.max(0, maxConnections - outboundLimits.maxOutbound);
  const peerManager = new PeerManager({
    maxOutbound: outboundLimits.maxOutbound,
    maxOutboundFullRelay: outboundLimits.maxOutboundFullRelay,
    maxInbound,
    params,
    bestHeight: bestBlock.height,
    datadir: mergedConfig.datadir,
    connect: config.connect,
    // `-nodnsseed` / `-dnsseed=0`. Defaults to true (DNS seeding on) when
    // unset. `-connect` forces connect-only mode independently (manager.ts
    // isConnectOnly), which skips DNS regardless of this flag.
    dnsSeed: mergedConfig.dnsSeed,
    listen: mergedConfig.listen,
    port: mergedConfig.port,
    bind: mergedConfig.bind,
    pruneMode: pruneManager !== undefined,
    asmapPath: resolvedAsmapPath,
    proxyManager,
    cjdnsReachable: mergedConfig.cjdnsReachable ?? false,
    // Self-address advertisement (Core -externalip / -discover). Parsed here
    // so a malformed --externalip fails startup instead of being ignored.
    discover: resolveDiscover(mergedConfig),
    externalIPs: (mergedConfig.externalIP ?? []).map((v) => {
      try {
        return parseExternalIP(v);
      } catch (err) {
        console.error(`Error: --externalip=${v}: ${(err as Error).message}`);
        process.exit(1);
      }
    }),
  });

  // A node started from a UTXO snapshot does not hold the block bodies below
  // the snapshot base: like Core (init.cpp, no NODE_NETWORK while the
  // historical chainstate is unfinished) it advertises NODE_NETWORK_LIMITED
  // only, before any peer sees a version message.
  {
    const origin = await applySnapshotHistoryServices(db, params, peerManager);
    if (origin) {
      console.log(
        `[snapshot] history below snapshot base ${origin.baseHeight} ` +
          `(${Buffer.from(origin.baseHash).reverse().toString("hex")}) not downloaded; ` +
          `not advertising NODE_NETWORK`,
      );
    }
  }

  if (peerManager.usingASMap()) {
    console.log(`Using ASMap-aware outbound connection routing (version: ${peerManager.getAsmapVersion()})`);
  }

  // Register header sync with peer manager
  headerSync.registerWithPeerManager(peerManager);

  // 7. Initialize block sync
  const blockSync = new BlockSync(db, params, headerSync, peerManager, chainState, mergedConfig.scriptThreads, cacheBytes);

  // 7a. Wire mempool for refill-on-reorg (Pattern B,
  // CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md).
  // BlockSync.connectBlock detects reorgs via tip-mismatch and re-feeds
  // disconnected non-coinbase txs back to the mempool, matching Bitcoin
  // Core's MaybeUpdateMempoolForReorg.  Must be wired BEFORE start() —
  // otherwise the first reorg-after-startup runs through with no refill.
  blockSync.setMempool(mempool);
  // Also wire mempool into chainState so invalidateblock / reconsiderblock
  // can invoke removeTransaction on conflicting mempool entries (the
  // chain/state.ts::invalidateBlock site at line 932 was already coded
  // to call this.mempool.removeTransaction but the setter was never
  // invoked from cli.ts — pre-existing latent gap surfaced by Pattern B).
  chainState.setMempool(mempool);

  // Wire prune manager into block sync so auto-prune scans run after each
  // connected block.  No-op when `pruneManager` is undefined (operator
  // did not pass `--prune=N`) or in manual mode (`--prune=1`).
  if (pruneManager) {
    blockSync.setPruneManager(pruneManager);
  }

  // Declare pruning to the chain-state manager so its reorg-depth bound
  // (reorganize()) matches the BlockSync live path: archive (no --prune)
  // follows the most-work chain to the fork point at any depth (Core parity),
  // a pruned node retains only the MIN_BLOCKS_TO_KEEP (288) undo window.
  chainState.setPruningEnabled(pruneManager !== undefined);

  // 7a-bis. Wire BIP-157/158 compact-block-filter index when
  // `--blockfilterindex=1`. The index ships in src/storage/indexes.ts
  // (`BlockFilterIndex`) but was previously never instantiated outside
  // tests. Constructing it here + handing it to BlockSync via the new
  // setter populates filters on every connected block; the REST server
  // (below) reads them via getFilter / getFilterHeader.
  //
  // Default OFF (matches Bitcoin Core's `DEFAULT_BLOCKFILTERINDEX = false`,
  // src/index/blockfilterindex.h).
  let filterIndex: BlockFilterIndex | undefined;
  if (mergedConfig.blockfilterindex) {
    filterIndex = new BlockFilterIndex(db, true);
    await filterIndex.init();
    // SLOW/INCORRECT-RESUME guard (mirrors Bitcoin Core BaseIndex::Rewind,
    // bitcoin-core/src/index/base.cpp:290). The filter index and the
    // chainstate flush on independent schedules, so an UNCLEAN exit can leave
    // the FILTER_TIP singleton AHEAD of the validated chain tip loaded above
    // by chainState.load(). If we let BlockSync resume in that state it would
    // chain new filter headers from a block the node no longer considers its
    // tip, corrupting the filter-header chain served to BIP-157 light clients.
    // Reconcile here — BEFORE blockSync.start() (the only window before the
    // per-block connect path fires) — rewinding the index down to bestHeight
    // when (and only when) it is ahead. No-op in the normal clean-restart case.
    {
      const validatedTip = chainState.getBestBlock();
      const didRewind = await filterIndex.reconcileToValidatedTip(
        validatedTip.height,
        validatedTip.hash
      );
      if (didRewind) {
        console.log(
          `[blockfilterindex] rewound filter index to validated tip ` +
            `height ${validatedTip.height} (unclean-exit recovery)`
        );
      }
    }
    // Seed the filter-header chain with the genesis block (height 0) so it
    // chains from the genesis filter header — exactly like Bitcoin Core's
    // BaseIndex, which begins at genesis. The genesis block is connected by
    // chainState.load() before this point but NEVER passes through the
    // per-block connect path that calls filterIndex.indexBlock, so without
    // this seed the block-1 filter header would chain from 0^256 and every
    // subsequent filter header would diverge from Core by the genesis link.
    // No-op on restart (currentHeight already >= 0). BIP-157 §"Filter Headers".
    try {
      const genesisBlock = deserializeBlock(new BufferReader(params.genesisBlock));
      await filterIndex.ensureGenesisIndexed(genesisBlock);
    } catch (err) {
      console.warn(
        `[blockfilterindex] could not seed genesis filter header: ${
          err instanceof Error ? err.message : String(err)
        } (filter-header chain may diverge from Core)`
      );
    }
    blockSync.setBlockFilterIndex(filterIndex);
    // BIP-157 Phase 2: wire the same filterIndex into ChainStateManager so
    // the dumptxoutset rollback dance and generateblock reorg path also
    // rewind the filter-header chain on disconnect (symmetric with
    // BlockSync's connect-side append). Same instance, same DB — both
    // write paths share state via the FILTER_TIP singleton.
    chainState.setBlockFilterIndex(filterIndex);
    console.log("[blockfilterindex] BIP-157/158 basic filter index enabled");
  }

  // 6c. Persistent, reorg-safe coinstatsindex (Bitcoin Core `-coinstatsindex`).
  // Maintains a per-height running MuHash3072 over the UTXO set + counts so
  // `gettxoutsetinfo "muhash" <hash_or_height>` can answer for a HISTORICAL
  // height byte-exactly vs Core, and `getindexinfo` reports it. Default OFF
  // (Core DEFAULT_COINSTATSINDEX = false). Wired into BOTH the BlockSync
  // primary connect/disconnect path (P2P/IBD + submitblock) AND the
  // ChainStateManager reorg paths (invalidateblock / reorganize /
  // generateblock) — the same instance/DB, so all connect/disconnect sites
  // maintain the one index.
  let coinStatsIndex: PersistentCoinStatsIndex | undefined;
  if (mergedConfig.coinstatsindex) {
    coinStatsIndex = new PersistentCoinStatsIndex(db, true);
    await coinStatsIndex.init();
    // Startup reconcile: the index is written after the chainstate commit, so
    // an unclean exit can leave it AHEAD of the validated tip. Rewind any
    // snapshot strictly above the validated tip before the connect path fires.
    {
      const validatedTip = chainState.getBestBlock();
      while (coinStatsIndex.getHeight() > validatedTip.height) {
        await coinStatsIndex.removeBlock(coinStatsIndex.getHeight());
      }
    }
    // Seed the genesis (height 0) snapshot = the empty UTXO set, since the
    // genesis block is connected by chainState.load() and never passes through
    // the per-block connect path. Symmetric with the blockfilterindex genesis
    // seed above. No-op on restart.
    try {
      await coinStatsIndex.ensureGenesisIndexed(params.genesisBlockHash);
    } catch (err) {
      console.warn(
        `[coinstatsindex] could not seed genesis snapshot: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
    blockSync.setCoinStatsIndex(coinStatsIndex);
    chainState.setCoinStatsIndex(coinStatsIndex);
    console.log("[coinstatsindex] per-height UTXO coinstats index enabled");
  }

  // 6d. Txo-spender index (Bitcoin Core `-txospenderindex`). Maintains a
  // spent-outpoint -> spending-tx mapping so `gettxspendingprevout` can answer
  // the CONFIRMED-spend path. Default OFF (Core DEFAULT_TXOSPENDERINDEX=false).
  // Wired into BOTH the BlockSync primary connect/disconnect path (P2P/IBD +
  // submitblock + LIVE reorg) AND the ChainStateManager reorg paths
  // (invalidateblock / reorganize) — the same instance/DB, so all
  // connect/disconnect sites maintain the one index.
  let txoSpenderIndex: TxoSpenderIndex | undefined;
  if (mergedConfig.txospenderindex) {
    txoSpenderIndex = new TxoSpenderIndex(db, true);
    await txoSpenderIndex.init();
    // Startup reconcile: the index is written after the chainstate commit, so
    // an unclean exit can leave it AHEAD of the validated tip. Rewind any height
    // strictly above the validated tip before the connect path fires. Reading
    // back the orphaned block to re-derive its keys is best-effort (a missing
    // block just rolls the tip pointer down).
    {
      const validatedTip = chainState.getBestBlock();
      while (txoSpenderIndex.getHeight() > validatedTip.height) {
        const h = txoSpenderIndex.getHeight();
        let orphan: import("../validation/block.js").Block | null = null;
        try {
          const hash = await db.getBlockHashByHeight(h);
          if (hash) {
            const raw = await db.getBlock(hash);
            if (raw) {
              orphan = deserializeBlock(new BufferReader(raw));
            }
          }
        } catch {
          orphan = null;
        }
        if (orphan) {
          await txoSpenderIndex.removeBlock(orphan, h);
        } else {
          // Cannot re-derive keys; roll the tip pointer down so we never serve a
          // tip ahead of chainstate (leftover records are overwritten/deleted
          // when the height is re-indexed or re-disconnected).
          await txoSpenderIndex.removeBlock(
            { header: { prevBlock: Buffer.alloc(32) } as any, transactions: [] } as any,
            h
          );
        }
      }
    }
    // Seed the genesis (height 0) tip marker — the genesis block is connected by
    // chainState.load() and never passes through the per-block connect path.
    // Symmetric with the coinstatsindex/blockfilterindex genesis seeds. No-op on
    // restart.
    try {
      await txoSpenderIndex.ensureGenesisIndexed();
    } catch (err) {
      console.warn(
        `[txospenderindex] could not seed genesis marker: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
    blockSync.setTxoSpenderIndex(txoSpenderIndex);
    chainState.setTxoSpenderIndex(txoSpenderIndex);
    console.log("[txospenderindex] spent-outpoint -> spending-tx index enabled");
  }

  // 7b. Wire mempool tx relay: accept incoming transactions via AcceptToMemoryPool
  // and relay accepted txs to peers via inventory trickling.
  const txRelay = new InventoryRelay((peer, inventory) => {
    peer.send({ type: "inv", payload: { inventory } });
  });

  // 7b-bis. Orphan-tx pool: hold txs whose inputs reference parents we have
  // not yet seen, so they can be re-evaluated on parent arrival rather than
  // silently dropped. Mirrors Bitcoin Core's `TxOrphanage`
  // (src/node/txorphanage.{h,cpp}); see also today's nimrod wiring at
  // 00656ba and the cross-impl DoS audit at
  // CORE-PARITY-AUDIT/_dos-misbehavior-cross-impl-audit-2026-05-06.md.
  // Closes the Pattern-A "module shipped, not wired" footnote from the
  // hotbuns DoS wave (commit 63b060c).
  const orphanPool = new OrphanPool();
  // Let BlockSync's AlreadyHaveTx consult the orphanage, so a tx already
  // parked awaiting its parent is neither re-requested nor re-validated.
  // Core: TxDownloadManagerImpl::AlreadyHaveTx (txdownloadman_impl.cpp:139).
  blockSync.setOrphanPool(orphanPool);
  // Bound on cascade-promote depth when a parent's arrival promotes
  // children that themselves promote grandchildren. Mirrors Core's
  // `MAX_ORPHAN_RESOLUTIONS_PER_TX` worklist guard — large enough to
  // resolve real chains, small enough to bound work on adversarial input.
  const ORPHAN_PROMOTE_MAX_ITER = 64;

  // Stable per-peer key. Matches the `host:port` shape used by
  // PeerManager.handlePeerDisconnect so eraseForPeer correlates correctly
  // across the connect/disconnect lifecycle.
  function peerKey(peer: import("../p2p/peer.js").Peer): string {
    return `${peer.host}:${peer.port}`;
  }

  // Mempool returns a string error when admission fails. The "missing input"
  // path is the only one the orphan pool should hold; everything else
  // (script fail, fee too low, double-spend) is a definitive reject and
  // would be a DoS hole if held.
  function isMissingInputError(err: string | undefined): boolean {
    if (typeof err !== "string") return false;
    // Mempool emits Bitcoin Core's canonical reject reason
    // (`bad-txns-inputs-missingorspent`, see validation.cpp:866). The legacy
    // `Missing input:` form is kept for back-compat with any older callers;
    // either is treated as "route to orphan pool".
    return (
      err.startsWith("bad-txns-inputs-missingorspent") ||
      err.startsWith("Missing input:")
    );
  }

  // "We already have this transaction" outcomes. In Bitcoin Core these never
  // reach AcceptToMemoryPool — AlreadyHaveTx drops them at the p2p layer — so
  // they never enter the recent-rejects filter. hotbuns can still produce them
  // (a same-txid different-witness relay, or a tx confirmed between our
  // AlreadyHaveTx probe and the mempool's own duplicate check), and treating
  // them as rejections would blacklist a tx we are actively holding or that
  // has just been mined.
  // Reference: bitcoin-core/src/validation.cpp:823-830 (txn-already-in-mempool,
  // txn-same-nonwitness-data-in-mempool) and :857-867 (txn-already-known).
  function isAlreadyHaveError(err: string | undefined): boolean {
    if (typeof err !== "string") return false;
    return (
      err.startsWith("txn-already-in-mempool") ||
      err.startsWith("txn-same-nonwitness-data-in-mempool") ||
      err.startsWith("txn-already-known")
    );
  }

  // Block-connected hook: drop orphans that just got mined (Core's
  // `EraseForBlock`). chainState already emits `blockConnected` whenever a
  // notification emitter is wired; we plumb a single shared emitter here so
  // mempool ZMQ-style txAccepted/txRemoved events and orphan housekeeping
  // share the same notification bus.
  const chainEvents = new EventEmitter();
  chainState.setNotificationEmitter(chainEvents);
  mempool.setNotificationEmitter(chainEvents);
  chainEvents.on("blockConnected", (block: import("../validation/block.js").Block) => {
    try {
      const confirmedTxids = block.transactions.map((tx) => getTxId(tx));
      // Core: TxDownloadManagerImpl::BlockConnected (txdownloadman_impl.cpp:
      // 95-108) — record every mined tx (txid AND wtxid) as recently confirmed
      // and forget any outstanding request for it. A mined tx leaves the
      // mempool, so without this filter every re-announcement of it earns a
      // fresh getdata plus a doomed acceptToMemoryPool. The coinbase is
      // skipped: it is never relayed and can never be announced to us.
      blockSync.markTxsConfirmed(
        block.transactions.slice(1).map((tx) => ({
          txidHex: getTxId(tx).toString("hex"),
          wtxidHex: getWTxId(tx).toString("hex"),
        }))
      );
      // Core: TxDownloadManagerImpl::ActiveTipChange (txdownloadman_impl.cpp:
      // 88-92) wipes the recent-rejects filter on every tip move, because most
      // rejections (min-fee, non-final locktime, ancestor limits, pool full)
      // are height-dependent policy calls that a new tip can flip.
      blockSync.onActiveTipChange();
      const removed = orphanPool.eraseForBlock(confirmedTxids);
      if (removed > 0) {
        console.log(`[orphan-pool] erased ${removed} orphans confirmed in block`);
      }
      // Expire stale orphans (Core: ORPHAN_TX_EXPIRE_TIME = 300s). Run on every
      // block connection so the sweep rate tracks block arrival (~10 min avg on
      // mainnet, faster on testnet4). Matches the cadence implied by Core's
      // EraseForBlock + LimitOrphans sweep pattern.
      const expired = orphanPool.expireOldOrphans();
      if (expired > 0) {
        console.log(`[orphan-pool] expired ${expired} stale orphan(s) (TTL=${300}s)`);
      }
      // Feed confirmed block data into the fee estimator so it can record
      // confirmation times for tracked transactions (Core: CBlockPolicyEstimator::
      // processBlock). Uses chainState.getBestBlock().height since the Block type
      // carries no height field and the emitter fires post-connect (tip updated).
      const blockHeight = chainState.getBestBlock().height;
      feeEstimator.processBlock(block, blockHeight);
      // Some confirmed txs may have been parents to orphans still in the
      // pool. Cascade-promote so their children can re-attempt admission
      // now that the chain has caught up.
      void Promise.all(block.transactions.map((tx) => processOrphanCascade(tx))).catch(
        (err) =>
          console.warn(
            `[orphan-pool] cascade error on block-connect: ${
              err instanceof Error ? err.message : String(err)
            }`
          )
      );
    } catch (err) {
      console.warn(
        `[orphan-pool] eraseForBlock failure: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
  });

  // Register all connected peers for relay
  peerManager.onMessage("__connect__", (peer) => {
    txRelay.addPeer(peer, true);
  });
  peerManager.onMessage("__disconnect__", (peer) => {
    txRelay.removePeer(peer);
    // Drop any orphans this peer announced — Core's TxOrphanage::EraseForPeer.
    // Cheap (peer-keyed scan over <=100 entries); avoids a misbehaving peer's
    // orphans lingering after disconnect and consuming cap slots.
    const dropped = orphanPool.eraseForPeer(peerKey(peer));
    if (dropped > 0) {
      console.log(
        `[orphan-pool] erased ${dropped} orphans on disconnect of ${peerKey(peer)}`
      );
    }
  });

  // Rate-limited logger for exceptions thrown out of the mempool-accept path
  // (see the INFRA GUARD note in the "tx" handler). Emits at most one compact
  // one-line message per 30s with a suppressed-count, instead of one full
  // source-mapped stack trace per offending tx. Never renders the Error object
  // (that is what triggers Bun's expensive source-frame reads).
  /**
   * Txids currently inside an `await mempool.acceptToMemoryPool(...)` call.
   *
   * WHY THIS EXISTS. Bitcoin Core holds `cs_main` for the whole of
   * AcceptToMemoryPool, so two peers' copies of the same transaction can never
   * be validated concurrently: the second one runs after the first has been
   * inserted and is rejected by the `txn-already-in-mempool` check
   * (validation.cpp:823-830). hotbuns' ATMP is async and yields at every UTXO
   * read (`await this.utxo.getUTXOAsync`), which sits AFTER the equivalent
   * duplicate check in `Mempool.addTransaction`. So when N peers deliver the
   * same tx in the same tick, all N handlers pass the duplicate check before
   * any of them inserts, and all N are "accepted" — each one re-running every
   * UTXO lookup and script verification, re-announcing to every peer, and
   * double-counting the tx in the fee estimator.
   *
   * Measured on the live mainnet node before this fix: 20,000 `[mempool]
   * Accepted tx` lines covered only 16,887 distinct txids (mean 1.18, max 4),
   * with the duplicates arriving from four different peers within a handful
   * of consecutive log lines.
   *
   * This latch restores Core's serialization: the first submission for a txid
   * runs, concurrent ones are dropped. Keyed by TXID (not wtxid) because that
   * is what the mempool is keyed by, so it is exactly the window the mempool's
   * own duplicate check cannot cover.
   */
  const txValidationInFlight = new Set<string>();

  /**
   * Single funnel for every `acceptToMemoryPool` call driven by relay (the p2p
   * `tx` handler and the orphan cascade). Applies the concurrency latch and
   * reports the outcome back to BlockSync's request tracker — Core's
   * MempoolAcceptedTx / MempoolRejectedTx (txdownloadman_impl.cpp:323, :350).
   *
   * Returns `null` when the submission was skipped because an identical txid
   * was already being validated; callers must treat that as "someone else is
   * handling it" and do no relay or cascade work of their own.
   */
  async function submitTxToMempool(
    tx: import("../validation/tx.js").Transaction,
    txidHex: string,
    wtxidHex: string
  ): Promise<{ accepted: boolean; error?: string } | null> {
    if (txValidationInFlight.has(txidHex)) return null;
    txValidationInFlight.add(txidHex);
    let result: { accepted: boolean; error?: string };
    try {
      result = await mempool.acceptToMemoryPool(tx);
    } finally {
      txValidationInFlight.delete(txidHex);
    }

    if (result.accepted) {
      // Core: MempoolAcceptedTx → ForgetTxHash(txid), ForgetTxHash(wtxid).
      blockSync.onMempoolAcceptedTx(txidHex, wtxidHex);
    } else if (typeof result.error === "string" && result.error.startsWith("fatal-error")) {
      // Gate 6: the node is shutting down after a fatal error — not a
      // rejection; only free the request slot.
      blockSync.clearTxRequestInFlight(txidHex, wtxidHex);
    } else if (isAlreadyHaveError(result.error)) {
      // "We already have it" is not a rejection — in Core these never reach
      // ATMP at all, AlreadyHaveTx catches them first. Putting them in the
      // rejects filter would blacklist a transaction we are actively holding.
      // Just free the request slot.
      blockSync.clearTxRequestInFlight(txidHex, wtxidHex);
    } else if (!isMissingInputError(result.error)) {
      // Core: MempoolRejectedTx adds to m_lazy_recent_rejects — but ONLY for
      // failures other than TX_MISSING_INPUTS, which is routed to the
      // orphanage instead so the tx stays reconsiderable once its parent
      // shows up. Mirror that split exactly.
      blockSync.markTxRejected(txidHex, wtxidHex);
    }
    return result;
  }

  let txAcceptThrowCount = 0;
  let txAcceptThrowLastLog = 0;
  const logTxAcceptThrow = (err: unknown): void => {
    txAcceptThrowCount++;
    const now = Date.now();
    if (now - txAcceptThrowLastLog < 30000) return;
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(
      `[mempool] dropped tx: accept threw (${msg}); ${txAcceptThrowCount} such since last log`
    );
    txAcceptThrowLastLog = now;
    txAcceptThrowCount = 0;
  };

  // Handle incoming tx messages: validate via AcceptToMemoryPool and relay
  // Reference: bitcoin-core/src/net_processing.cpp ProcessMessage(NetMsgType::TX)
  // Core returns early at line 4395: if (m_chainman.IsInitialBlockDownload()) return;
  // Reason: during IBD the UTXO set is incomplete so we cannot validate scripts or
  // check coinbase maturity; accepting into the mempool would pollute it with txs
  // that may be unconfirmable once the full chain is known.
  //
  // The handler is not called from the socket callback directly: `tx`
  // messages go through a TxIngressQueue (src/p2p/tx_ingress.ts) that runs
  // them one at a time, round-robin one-per-peer, yielding to the event loop
  // between them — Core's ProcessMessages shape. Before this, every tx in a
  // socket read started its own concurrent acceptToMemoryPool and the burst
  // ran to completion ahead of RPC requests and timers (RPC starvation,
  // getblockcount timing out at 90 s on mainnet 2026-09-30).
  const handleTxMessage = async (peer: import("../p2p/peer.js").Peer, msg: NetworkMessage): Promise<void> => {
    if (msg.type !== "tx") return;
    // IBD skip gate — mirrors Core net_processing.cpp:4395
    if (!blockSync.isIBDComplete()) return;
    const tx = msg.payload.tx;

    const txid = getTxId(tx);
    const txidHex = txid.toString("hex");
    const wtxidHex = getWTxId(tx).toString("hex");

    // Core: TxDownloadManagerImpl::ReceivedTx (txdownloadman_impl.cpp:505-527)
    // marks the response received — freeing the request slot — BEFORE the
    // AlreadyHaveTx drop check, so even a duplicate delivery releases the
    // marker. Do the same, and for both hash forms since the announcing peer
    // may have used either.
    blockSync.clearTxRequestInFlight(txidHex, wtxidHex);

    // AlreadyHaveTx: orphanage / recent-rejects / recent-confirmed / mempool.
    // This is the whole point of the pre-check — a duplicate now costs four
    // hash-set probes instead of a full acceptToMemoryPool with its UTXO reads
    // and script verification. Core drops here too, without penalising the
    // peer (txdownloadman_impl.cpp:527 → `return {false, nullopt}`).
    if (blockSync.alreadyHaveTx(txidHex, wtxidHex)) return;

    // INFRA GUARD (not a consensus change): mempool script validation can THROW
    // (e.g. a taproot key-path spend reaches verifyScript without a taproot
    // context and raises TAPROOT_CONTEXT_MISSING). This async handler had no
    // try/catch, so the throw escaped as an *unhandled promise rejection*. Bun's
    // process-level handler then rendered a full stack trace with source-map
    // code frames (synchronous source-file reads) on every such tx — flooding
    // the log (132MB) and starving the single-threaded event loop, which made
    // the RPC server (Bun.serve) time out (observed as UNREACHABLE in the
    // attestation harness at --max-time 90). Catching here converts the crash
    // into the SAME accept/reject outcome that already occurred (the tx was
    // dropped when it threw — no relay, no orphan-add) but without the flood.
    // The accept/reject DECISION is unchanged; only error handling + logging is.
    let result: { accepted: boolean; error?: string } | null;
    try {
      result = await submitTxToMempool(tx, txidHex, wtxidHex);
    } catch (err) {
      logTxAcceptThrow(err);
      return;
    }
    // null = an identical txid was already mid-validation in another handler;
    // that handler owns the relay/cascade work for this tx.
    if (result === null) return;
    try {
      if (result.accepted) {
        // Successful admission. Relay to peers and cascade-promote any orphans
        // that were waiting on this tx as a parent.
        const entry = mempool.getTransaction(txid);
        const feeRate = entry ? entry.feeRate : 0;
        txRelay.queueTxToAllFiltered(txidHex, feeRate);
        console.log(`[mempool] Accepted tx ${txidHex.slice(0, 16)}... from ${peer.host}`);
        // Track the newly-admitted tx in the fee estimator so processBlock can
        // record its confirmation time later (Core: CBlockPolicyEstimator::
        // processTransaction). Only called post-IBD (guarded above).
        feeEstimator.trackTransaction(txid, chainState.getBestBlock().height);
        await processOrphanCascade(tx);
      } else if (isMissingInputError(result.error)) {
        // Missing input — try the orphan pool. Core's net_processing.cpp
        // routes TX_MISSING_INPUTS into AddTx() instead of marking the tx
        // recently-rejected, so the real parent can still be requested
        // (it will arrive via a peer's INV/HEADERS/getdata flow).
        const admit = orphanPool.add(tx, peerKey(peer));
        if (admit.ok) {
          console.log(
            `[orphan-pool] held ${admit.entry.txid.toString("hex").slice(0, 16)}... ` +
              `from ${peer.host} (pool=${orphanPool.size()})`
          );
        }
        // ok=false is a quiet drop — duplicate / oversize / peer-cap bounds.
      }
    } catch (err) {
      // Post-acceptance work (relay / orphan cascade) threw — again, catch so it
      // cannot escape as an unhandled rejection and flood the event loop.
      logTxAcceptThrow(err);
    }
  };

  // Per-peer byte bound (audit 2026-10-29 H3): a peer whose queued txs pass
  // 5 MB stops being read until they are validated, and a disconnected
  // peer's queue is discarded instead of validated.
  const TX_INGRESS_HOLD = "tx-ingress";
  const txIngress = new TxIngressQueue<import("../p2p/peer.js").Peer, NetworkMessage>({
    process: handleTxMessage,
    onError: logTxAcceptThrow,
    sizeOf: (msg) => (msg.type === "tx" ? getTxTotalSize(msg.payload.tx) : 0),
    onPeerPause: (peer) => peer.holdIngress(TX_INGRESS_HOLD),
    onPeerResume: (peer) => peer.releaseIngress(TX_INGRESS_HOLD),
  });
  nodeTxIngress = txIngress;
  blockSync.setTxIngressQueue(txIngress);
  peerManager.onMessage("__disconnect__", (peer) => {
    txIngress.drop(peer);
  });
  peerManager.onMessage("tx", (peer: import("../p2p/peer.js").Peer, msg: NetworkMessage) => {
    if (msg.type !== "tx") return;
    txIngress.enqueue(peer, msg);
  });

  /**
   * Cascade-promote orphans whose parent just resolved (entered mempool or
   * was confirmed in a connected block). Bounded worklist mirroring Core's
   * `ProcessOrphanTx` retry loop — children promoted in one round can
   * themselves resolve grandchildren, but the iteration cap protects us
   * from adversarially-deep chains.
   */
  async function processOrphanCascade(parent: import("../validation/tx.js").Transaction): Promise<void> {
    const worklist: import("../validation/tx.js").Transaction[] = [parent];
    let iter = 0;
    while (worklist.length > 0 && iter < ORPHAN_PROMOTE_MAX_ITER) {
      iter++;
      const next = worklist.shift()!;
      const children = orphanPool.onParentAdmitted(next);
      for (const child of children) {
        const childTxidHexKey = child.txid.toString("hex");
        // Same funnel as the p2p path. Matters here too: the blockConnected
        // hook fires `Promise.all(block.transactions.map(processOrphanCascade))`,
        // so many cascades run concurrently and a child with two missing
        // parents can be handed to two of them in the same tick.
        const childResult = await submitTxToMempool(
          child.tx,
          childTxidHexKey,
          child.wtxid.toString("hex")
        );
        if (childResult === null) continue;
        if (childResult.accepted) {
          orphanPool.eraseTx(child.wtxid);
          const childTxidHex = child.txid.toString("hex");
          const childEntry = mempool.getTransaction(child.txid);
          const childFeeRate = childEntry ? childEntry.feeRate : 0;
          txRelay.queueTxToAllFiltered(childTxidHex, childFeeRate);
          console.log(
            `[orphan-pool] promoted ${childTxidHex.slice(0, 16)}... ` +
              `(parent ${getTxId(next).toString("hex").slice(0, 16)}...)`
          );
          // This child may itself have children waiting on it; queue.
          worklist.push(child.tx);
        } else if (!isMissingInputError(childResult.error)) {
          // Definitively-bad orphan (script fail, fee too low, etc.) — drop
          // it so cap slots are freed. Still-missing-input means another
          // ancestor is missing; leave it in the pool for the next parent.
          orphanPool.eraseTx(child.wtxid);
        }
      }
    }
  }

  // BIP-35: respond to "mempool" with one or more "inv" messages enumerating
  // every txid in our mempool. Reference: bitcoin-core net_processing.cpp,
  // ProcessMessage() handler for NetMsgType::MEMPOOL.
  //
  // Core's gate (net_processing.cpp ~line 4855):
  //   if (!(peer->m_our_services & NODE_BLOOM)
  //       && !pfrom.HasPermission(NetPermissionFlags::Mempool))
  //     return;
  //
  // hotbuns has no per-peer permission system, so we collapse the gate to
  // just "did *we* advertise NODE_BLOOM?" — the same boolean we used to
  // OR the bit into params.services above (mergedConfig.peerBloomFilters).
  // When the gate is closed we silently drop the message; we deliberately
  // do NOT disconnect the peer (Core's `pfrom.fDisconnect = true` branch)
  // because hotbuns lacks a NoBan permission distinction and a sloppy
  // disconnect on every spurious mempool ping would churn the fleet.
  const advertisingNodeBloom = (params.services & NODE_BLOOM_BIT) !== 0n;
  // bitcoin-core caps invs at MAX_INV_SZ = 50_000 entries per message.
  const MAX_INV_PER_MESSAGE = 50_000;
  peerManager.onMessage("mempool", (peer: import("../p2p/peer.js").Peer, _msg: NetworkMessage) => {
    if (!advertisingNodeBloom) {
      // BIP-35 gate closed: we never advertised NODE_BLOOM, so honoring
      // a mempool request would be a protocol surprise. Drop and return.
      return;
    }
    const txids = mempool.getAllTxids();
    if (txids.length === 0) return;
    // BIP-339 (wtxid relay) is negotiated per-peer with `wtxidrelay`. When
    // the peer signaled wtxidrelay we should announce by witness txid using
    // MSG_WTX (=5); otherwise BIP-144 MSG_WITNESS_TX (=0x40000001) is the
    // legacy witness-aware advertisement. hotbuns does not yet track
    // per-peer wtxidrelay state, so we conservatively advertise as
    // MSG_WITNESS_TX — matches the existing relay path and is what Core
    // emits for non-wtxidrelay peers (sans the witness flag, which we set
    // to keep witness-capable receivers happy).
    for (let i = 0; i < txids.length; i += MAX_INV_PER_MESSAGE) {
      const slice = txids.slice(i, i + MAX_INV_PER_MESSAGE);
      const inventory: InvVector[] = slice.map((hash) => ({
        type: InvType.MSG_WITNESS_TX,
        hash,
      }));
      peer.send({ type: "inv", payload: { inventory } });
    }
  });

  // BIP-157: register the three compact-block-filter request handlers
  // (FIX-85). All three funnel through processGetCFilters /
  // processGetCFHeaders / processGetCFCheckPt in src/p2p/cfilter_handlers.ts
  // which mirror Bitcoin Core's PrepareBlockFilterRequest +
  // ProcessGetCF{Filters,Headers,CheckPt} in src/net_processing.cpp.
  //
  // Validation invariants (all five trigger peer.misbehaving(100) +
  // disconnect, matching Core node.fDisconnect = true):
  //   - filter_type != BASIC (0)            → unsupported
  //   - NODE_COMPACT_FILTERS not advertised → unsupported
  //   - stop_hash not in our chain          → invalid hash
  //   - start_height > stop_height          → invalid range
  //   - stop_height - start_height + 1 > max → too many requested
  //
  // CRITICAL: NODE_COMPACT_FILTERS is OR'd into params.services ABOVE
  // (gated on mergedConfig.blockfilterindex) only when the operator
  // enabled --blockfilterindex.  So the gate inside
  // prepareBlockFilterRequest will close cleanly when the operator
  // has not enabled the index, and getcf* messages from peers will
  // disconnect them (Core parity).
  const cfilterDeps: import("../p2p/cfilter_handlers.js").CFilterHandlerDeps = {
    db,
    filterIndex,
    ourServices: peerManager.getAdvertisedServices(),
  };
  peerManager.onMessage("getcfilters", async (peer, msg) => {
    if (msg.type !== "getcfilters") return;
    const { processGetCFilters } = await import("../p2p/cfilter_handlers.js");
    await processGetCFilters(peer, msg.payload, cfilterDeps, (p, resp) => {
      p.send({ type: "cfilter", payload: resp });
    });
  });
  peerManager.onMessage("getcfheaders", async (peer, msg) => {
    if (msg.type !== "getcfheaders") return;
    const { processGetCFHeaders } = await import("../p2p/cfilter_handlers.js");
    await processGetCFHeaders(peer, msg.payload, cfilterDeps, (p, resp) => {
      p.send({ type: "cfheaders", payload: resp });
    });
  });
  peerManager.onMessage("getcfcheckpt", async (peer, msg) => {
    if (msg.type !== "getcfcheckpt") return;
    const { processGetCFCheckPt } = await import("../p2p/cfilter_handlers.js");
    await processGetCFCheckPt(peer, msg.payload, cfilterDeps, (p, resp) => {
      p.send({ type: "cfcheckpt", payload: resp });
    });
  });
  // Response-side log-only arms — these are messages WE send, but a peer
  // sending one to us is unexpected. Register a no-op handler so the
  // dispatch table fully covers the BIP-157 message set; preventing
  // fall-through to the default unknown-message logger matches the
  // clearbit FIX-84 / blockbrew FIX-74 "all six BIP-157 arms registered"
  // pattern. Log at debug volume (single line) so an adversarial peer
  // sending us cfheaders cannot flood the log.
  peerManager.onMessage("cfilter", (peer) => {
    console.log(`P2P: received unsolicited cfilter from ${peer.host}:${peer.port} (ignored)`);
  });
  peerManager.onMessage("cfheaders", (peer) => {
    console.log(`P2P: received unsolicited cfheaders from ${peer.host}:${peer.port} (ignored)`);
  });
  peerManager.onMessage("cfcheckpt", (peer) => {
    console.log(`P2P: received unsolicited cfcheckpt from ${peer.host}:${peer.port} (ignored)`);
  });

  // 8. Start RPC server
  const rpcConfig: RPCServerConfig = {
    port: mergedConfig.rpcPort,
    host: "127.0.0.1",
    rpcUser: mergedConfig.rpcUser,
    rpcPassword: mergedConfig.rpcPassword,
    datadir: mergedConfig.datadir,
    tlsCertPath: mergedConfig.rpcTlsCert,
    tlsKeyPath: mergedConfig.rpcTlsKey,
  };

  // Multi-wallet manager: required for the wallet RPC surface
  // (createwallet/loadwallet/getnewaddress/...). Without it the RPC server
  // skips registering every wallet method (server.ts gates them on
  // `this.walletManager`), so they 404 with -32601. WalletManager only
  // accepts mainnet/testnet/regtest; testnet4 maps to the testnet wallet
  // namespace (same convention as the single-wallet path in this file).
  const walletNetwork: "mainnet" | "testnet" | "regtest" =
    mergedConfig.network === "regtest"
      ? "regtest"
      : mergedConfig.network === "mainnet"
        ? "mainnet"
        : "testnet";
  const walletManager = new WalletManager(mergedConfig.datadir, walletNetwork);

  const rpcDeps: RPCServerDeps = {
    chainState,
    mempool,
    peerManager,
    feeEstimator,
    fallbackFeeSatKvB,
    headerSync,
    db,
    params,
    blockSync,
    pruneManager,
    walletManager,
    // Live P2P orphan pool — enumerated by the getorphantxs RPC
    // (Core-parity; rpc/mempool.cpp). The same instance the block/peer
    // handlers add/erase orphans against above.
    orphanPool,
    // Present only when --blockfilterindex=1 (undefined otherwise). Lets
    // getindexinfo report the running "basic block filter index" entry,
    // matching Core's ForEachBlockFilterIndex guard (only running indexes
    // are listed).
    filterIndex,
    // Present only when --coinstatsindex=1 (undefined otherwise). Backs
    // gettxoutsetinfo at a historical hash_or_height and getindexinfo's
    // "coinstatsindex" entry.
    coinStatsIndex,
    // Present only when --txospenderindex=1 (undefined otherwise). Backs the
    // confirmed-spend path of gettxspendingprevout and getindexinfo's
    // "txospenderindex" entry.
    txoSpenderIndex,
    // Core's -txindex (default off). Gates getrawtransaction without a
    // blockhash and the getindexinfo "txindex" entry.
    txindex: mergedConfig.txindex,
  };

  const rpcServer = new RPCServer(rpcConfig, rpcDeps);

  // Our address is not advertised during IBD (Core MaybeSendAddr). Use the
  // same latched predicate getblockchaininfo.initialblockdownload reports, so
  // the gate and the RPC can never disagree.
  peerManager.setIBDProvider(() => rpcServer.isInitialBlockDownload());

  // Wallet UTXO ledger: scan every block that connects to the active tip for
  // outputs paying wallet addresses (credit) and inputs spending wallet coins
  // (debit). Mirrors Bitcoin Core's CWallet::blockConnected notification
  // (src/wallet/wallet.cpp). Without this hook WalletManager.processBlock has
  // no caller outside the unit tests, so the ledger stays empty and
  // getbalance/listunspent are always 0/[] and sendtoaddress fails with
  // "Insufficient funds". This is the one missing wire to a wallet-native spend.
  //
  // Registered on the same shared `chainEvents` bus the orphan pool + fee
  // estimator already listen on (set on chainState above). `walletManager` is
  // captured by closure; the listener only fires asynchronously after
  // blockSync.start(), well past this const's initialization, so there is no
  // temporal-dead-zone hazard. Best-effort — a wallet bookkeeping failure must
  // never roll back a fully-validated block (the ledger is reconstructible via
  // rescan / scantxoutset, which reads the authoritative on-chain UTXO set).
  chainEvents.on("blockConnected", (block: import("../validation/block.js").Block) => {
    const blockHeight = chainState.getBestBlock().height;
    // Keep the mempool's notion of the chain tip current. The mempool uses
    // tipHeight for coinbase-maturity checks (depth = tipHeight - utxo.height)
    // and BIP-113. The IBD/P2P connect path updates it (sync/blocks.ts:3094),
    // but the RPC-mined connect path (generatetoaddress -> chainState.connectBlock)
    // does NOT, so without this a wallet-native sendtoaddress that spends a mined
    // coinbase is rejected with "premature-spend-of-coinbase: depth -1" (the
    // exact stale-tipHeight failure documented at sync/blocks.ts:3088). Set it
    // here so BOTH connect paths converge through the shared notification bus.
    try {
      mempool.setTipHeight(blockHeight);
    } catch (err) {
      console.warn(
        `[mempool] setTipHeight failure on block-connect: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
    try {
      walletManager.processBlock(block, blockHeight);
    } catch (err) {
      console.warn(
        `[wallet] processBlock failure on block-connect: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
  });
  // Symmetric reorg safety: reverse a block's wallet credits when the tip is
  // disconnected so the ledger does not over-count coins that no longer exist
  // on the active chain. chainState emits `blockDisconnected` from
  // disconnectBlock (state.ts:772). Best-effort, mirrors the connect side.
  // `walletManager.disconnectBlock` only removes outputs this block created
  // (the conservative, lossless half of a reorg) — it does NOT attempt to
  // restore inputs the block spent, because the wallet retains no per-block
  // undo data for the prior coin amounts. The lossless credit-reversal keeps
  // the ledger from over-counting; the rare spent-input case is recoverable via
  // a future rescan / scantxoutset reconciliation.
  chainEvents.on(
    "blockDisconnected",
    (block: import("../validation/block.js").Block) => {
      // Core: TxDownloadManagerImpl::BlockDisconnected (txdownloadman_impl.cpp:
      // 112-123) resets the recently-confirmed filter on any disconnect —
      // transactions from a disconnected block become relayable again, and
      // leaving them in the filter would make us refuse to re-download them.
      blockSync.onBlockDisconnected();
      try {
        walletManager.disconnectBlock(block);
      } catch (err) {
        console.warn(
          `[wallet] disconnectBlock failure on block-disconnect: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }
  );

  // 8-bis. Wallet persistence lifecycle: load the startup wallets, then
  // reconcile each to the current chain tip.
  //
  // (1) loadStartupWallets reads every wallet listed in settings.json (those
  //     created/loaded with load_on_startup=true). A corrupt/partial wallet
  //     file is recovered-what's-valid + quarantined as a .bad copy by
  //     Wallet.load and never crashes startup (the manager's loop catches and
  //     logs per-wallet failures).
  // (2) reconcileToTip scans the gap from each wallet's persisted
  //     lastSyncedHeight to the active tip through the same block-scan path the
  //     live connect loop uses, so a wallet that missed blocks while the node
  //     was down — or was just restored from seed — catches up. It also
  //     re-derives confirmations from the current tip.
  //
  // Skipped on the one-shot import/snapshot exits (those never run a node).
  //
  // loadStartupWallets is fast and runs synchronously here (wallet RPCs need
  // the wallets loaded). reconcileToTip is NOT awaited here: it can scan from a
  // wallet's persisted lastSyncedHeight to the tip, but on a first deploy or a
  // seed-restore that locator is -1 — i.e. a full ~950k-block scan in Bun.
  // Awaiting it on the boot path blocks every service below it (peerManager,
  // blockSync, rpcServer.start) for the whole scan, so the node never binds RPC
  // and wedges (the exact failure mode that kept ouroboros down). Core keeps
  // RPC responsive while the wallet rescans (getwalletinfo.scanning); mirror
  // that by deferring the reconcile to a background task fired AFTER the
  // services come up (see below, post rpcServer.start()).
  let startBackgroundWalletReconcile: (() => void) | null = null;
  if (!mergedConfig.importBlocks && !mergedConfig.loadSnapshot) {
    const getBlockAt = async (
      height: number
    ): Promise<import("../validation/block.js").Block | null> => {
      const hash = await db.getBlockHashByHeight(height);
      if (!hash) return null;
      const raw = await db.getBlock(hash);
      if (!raw) return null;
      try {
        return deserializeBlock(new BufferReader(Buffer.from(raw)));
      } catch {
        return null;
      }
    };
    try {
      await walletManager.loadStartupWallets("hotbuns");
    } catch (err) {
      // Loading is best-effort at startup — a wallet error must never prevent
      // the node itself from coming up.
      console.error(
        `[wallet] startup load failed: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
    startBackgroundWalletReconcile = () => {
      // Re-read the tip at call time (blockSync may have advanced it).
      const tipHeight = chainState.getBestBlock().height;
      void walletManager.reconcileToTip(getBlockAt, tipHeight).catch((err) => {
        console.error(
          `[wallet] background reconcileToTip failed: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      });
    };
  }

  // 8a. Optional REST server (Core-parity `-rest`).
  //
  // Bitcoin Core registers REST handlers on the same HTTPServer as the
  // JSON-RPC. hotbuns runs RPC and REST as two separate Bun.serve
  // instances (Bun.serve is one-handler-per-server), so when REST is
  // enabled without an explicit `--rest-port` we default to
  // `rpcPort + 1` to avoid an EADDRINUSE collision with the RPC
  // listener. Operators wanting REST on the same port as Core can
  // simply not enable RPC, or pick a free port via `--rest-port`.
  //
  // REST is opt-in via `--rest=1` (default OFF, matching
  // Core's `DEFAULT_REST_ENABLE = false` in init.cpp). The bind is
  // 127.0.0.1 (no auth, GET-only — same as Core).
  let restServer: RESTServer | undefined;
  if (mergedConfig.rest) {
    const restPort = mergedConfig.restPort ?? mergedConfig.rpcPort + 1;
    const restConfig: RESTServerConfig = {
      port: restPort,
      host: "127.0.0.1",
      txIndexEnabled: false, // hotbuns has no `-txindex` user-facing flag yet; mempool lookup still works.
    };
    const restDeps: RESTServerDeps = {
      chainState,
      mempool,
      headerSync,
      db,
      params,
      filterIndex,
    };
    try {
      restServer = new RESTServer(restConfig, restDeps);
    } catch (err) {
      const msg = (err as Error)?.message ?? String(err);
      console.error(
        `[rest] failed to construct REST server on 127.0.0.1:${restPort}: ${msg} — continuing without REST`
      );
      restServer = undefined;
    }
  }

  // Store running node state
  runningNode = {
    db,
    chainState,
    peerManager,
    rpcServer,
    restServer,
    headerSync,
    blockSync,
    feeEstimator,
    feeEstimatesPath,
    mempool,
    datadir: mergedConfig.datadir,
    pruneManager,
    filterIndex,
    txindex: mergedConfig.txindex,
    proxyManager: proxyManager ?? undefined,
    walletManager,
  };

  // Set shutdown callback for RPC stop command
  rpcServer.setShutdownCallback(() => {
    gracefulShutdown();
  });

  // Gate 6 (Core AbortNode -> StartShutdown): a latched fatal system fault
  // runs the SAME shutdown as RPC `stop` / SIGTERM; gracefulShutdown sees the
  // latch, skips every UTXO flush, and exits 1 so systemd restarts the node
  // from its last durable state.
  setAbortAction(() => {
    void gracefulShutdown();
  });

  // 9. Register signal handlers (SIGINT, SIGTERM) for graceful shutdown
  process.on("SIGINT", () => {
    console.log("\nReceived SIGINT, shutting down...");
    gracefulShutdown();
  });

  process.on("SIGTERM", () => {
    console.log("\nReceived SIGTERM, shutting down...");
    gracefulShutdown();
  });

  // Event-loop lag: logs "[loop-lag] event loop blocked N ms" past 2 s. The
  // RPC server shares this thread, so this is the queueing delay any RPC
  // request saw at that moment.
  nodeLoopLag = new LoopLagMonitor();
  nodeLoopLag.start();

  // Start services
  await peerManager.start();
  await blockSync.start();
  rpcServer.start();

  // Now that RPC + P2P are up, kick the wallet history reconcile in the
  // BACKGROUND (see the load section above). It scans the gap from each
  // wallet's lastSyncedHeight to tip through the same processBlock path the
  // live connect loop uses; deferring it here means even a full-chain scan
  // (first deploy / seed-restore) never blocks node boot or RPC bind.
  if (startBackgroundWalletReconcile) startBackgroundWalletReconcile();
  // Start REST server (opt-in via --rest=1). Bind failure is non-fatal:
  // a busy REST port should not crash the daemon — log + continue.
  if (restServer) {
    try {
      restServer.start();
    } catch (err) {
      const msg = (err as Error)?.message ?? String(err);
      console.error(
        `[rest] failed to bind REST listener: ${msg} — continuing without REST`
      );
      // Drop the reference so shutdown doesn't try to stop a server that never started.
      restServer = undefined;
      if (runningNode) runningNode.restServer = undefined;
    }
  }

  // Start Prometheus metrics server (also serves /health for supervisors).
  // Bind failure is non-fatal: a busy port (e.g. another node already on
  // 9332) should not crash the daemon. Log + continue without metrics —
  // matches the nimrod fix in `f063545`.
  const metricsPort = mergedConfig.metricsPort;
  if (metricsPort > 0) {
    try {
      const metricsServer = Bun.serve({
      port: metricsPort,
      hostname: "0.0.0.0",
      fetch: (req) => {
        const url = new URL(req.url);
        // Liveness/readiness probe — minimal endpoint that supervisors
        // (systemd, docker HEALTHCHECK, k8s) can hit on the metrics port.
        if (url.pathname === "/health") {
          const height = chainState.getBestBlock().height;
          const peers = peerManager.getConnectedPeers().length;
          return new Response(
            JSON.stringify({
              status: "ok",
              network: mergedConfig.network,
              height,
              peers,
              pid: process.pid,
            }),
            {
              headers: { "Content-Type": "application/json" },
            }
          );
        }
        const height = chainState.getBestBlock().height;
        const peers = peerManager.getConnectedPeers().length;
        const mempoolCount = mempool.getSize();
        // Process memory gauges (bytes) — same values the IBD log prints
        // (sync/blocks.ts:3757). Surfaces the IBD-phase real-leak / native
        // (mimalloc) retention that the MemoryMax cgroup cap backstops.
        // Mirrors Core's getmemoryinfo RPC. Observability-only, additive.
        const mem = process.memoryUsage();
        const body =
          `# HELP bitcoin_blocks_total Current block height\n` +
          `# TYPE bitcoin_blocks_total gauge\n` +
          `bitcoin_blocks_total ${height}\n` +
          `# HELP bitcoin_peers_connected Number of connected peers\n` +
          `# TYPE bitcoin_peers_connected gauge\n` +
          `bitcoin_peers_connected ${peers}\n` +
          `# HELP bitcoin_mempool_size Mempool transaction count\n` +
          `# TYPE bitcoin_mempool_size gauge\n` +
          `bitcoin_mempool_size ${mempoolCount}\n` +
          `# HELP bitcoin_mem_rss_bytes Resident set size in bytes\n` +
          `# TYPE bitcoin_mem_rss_bytes gauge\n` +
          `bitcoin_mem_rss_bytes ${mem.rss}\n` +
          `# HELP bitcoin_mem_heap_used_bytes V8 heap in use in bytes\n` +
          `# TYPE bitcoin_mem_heap_used_bytes gauge\n` +
          `bitcoin_mem_heap_used_bytes ${mem.heapUsed}\n` +
          `# HELP bitcoin_mem_heap_total_bytes V8 heap allocated in bytes\n` +
          `# TYPE bitcoin_mem_heap_total_bytes gauge\n` +
          `bitcoin_mem_heap_total_bytes ${mem.heapTotal}\n` +
          `# HELP bitcoin_mem_external_bytes C++ objects bound to JS in bytes\n` +
          `# TYPE bitcoin_mem_external_bytes gauge\n` +
          `bitcoin_mem_external_bytes ${mem.external}\n` +
          `# HELP bitcoin_mem_arraybuffers_bytes ArrayBuffer/Buffer memory in bytes\n` +
          `# TYPE bitcoin_mem_arraybuffers_bytes gauge\n` +
          `bitcoin_mem_arraybuffers_bytes ${mem.arrayBuffers}\n` +
          `# HELP bitcoin_event_loop_lag_ms Lateness of the last event-loop probe timer\n` +
          `# TYPE bitcoin_event_loop_lag_ms gauge\n` +
          `bitcoin_event_loop_lag_ms ${Math.round(nodeLoopLag?.stats.lastMs ?? 0)}\n` +
          `# HELP bitcoin_event_loop_lag_max_ms Worst event-loop probe lateness since start\n` +
          `# TYPE bitcoin_event_loop_lag_max_ms gauge\n` +
          `bitcoin_event_loop_lag_max_ms ${Math.round(nodeLoopLag?.stats.maxMs ?? 0)}\n` +
          `# HELP bitcoin_rpc_request_max_ms Slowest RPC request (arrival to response) since start\n` +
          `# TYPE bitcoin_rpc_request_max_ms gauge\n` +
          `bitcoin_rpc_request_max_ms ${Math.round(rpcServer.getRequestTimingStats().maxMs)}\n` +
          `# HELP bitcoin_tx_ingress_queued Relayed transactions waiting for validation\n` +
          `# TYPE bitcoin_tx_ingress_queued gauge\n` +
          `bitcoin_tx_ingress_queued ${nodeTxIngress?.size() ?? 0}\n`;
        return new Response(body, {
          headers: {
            "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
          },
        });
      },
    });
    console.log(`Prometheus metrics server listening on http://0.0.0.0:${metricsPort} (/health probe enabled)`);
    } catch (err) {
      const msg = (err as Error)?.message ?? String(err);
      console.error(
        `[metrics] failed to bind port ${metricsPort}: ${msg} — continuing without metrics`
      );
    }
  }

  // Optional ready-fd handshake: write "ready\n" so a supervisor can
  // synchronize on full startup.  Best-effort; a closed fd is not fatal.
  if (typeof mergedConfig.readyFd === "number" && mergedConfig.readyFd >= 0) {
    try {
      fs.writeSync(mergedConfig.readyFd, "ready\n");
    } catch (e) {
      console.error(
        `Failed to write to --ready-fd=${mergedConfig.readyFd}:`,
        (e as Error).message
      );
    }
  }

  // 10. Log startup message
  const peerCount = peerManager.getConnectedPeers().length;
  console.log(
    `hotbuns v0.1.0 | network=${mergedConfig.network} | height=${bestBlock.height} | peers=${peerCount} | rpc=127.0.0.1:${mergedConfig.rpcPort}`
  );
}

/**
 * Graceful shutdown sequence.
 */
let shutdownInProgress = false;

/** Relayed-tx ingress queue of the running node (stopped on shutdown). */
let nodeTxIngress: TxIngressQueue<import("../p2p/peer.js").Peer, NetworkMessage> | null = null;
/** Event-loop lag monitor of the running node. */
let nodeLoopLag: LoopLagMonitor | null = null;

async function gracefulShutdown(): Promise<void> {
  // RPC `stop` and SIGTERM/SIGINT (systemd, stop_mainnet.sh, the dispatcher)
  // all land here. A second request while the first is still waiting for the
  // in-flight block connect must not run a parallel shutdown (which would
  // close the DB under the first one's flush) or exit early.
  if (shutdownInProgress) {
    console.log("Shutdown already in progress; waiting for it to finish...");
    return;
  }
  shutdownInProgress = true;
  if (!runningNode) {
    process.exit(isFatal() ? 1 : 0);
    return;
  }

  console.log("Stopping services...");

  // 0. Stop draining relayed transactions and the lag monitor.
  nodeTxIngress?.stop();
  nodeLoopLag?.stop();

  // 1. Stop RPC + REST servers
  runningNode.rpcServer.stop();
  if (runningNode.restServer) {
    try {
      runningNode.restServer.stop();
    } catch (err) {
      // Idempotent best-effort stop — log and continue.
      const msg = (err as Error)?.message ?? String(err);
      console.error(`[rest] stop failed: ${msg}`);
    }
  }

  // 2. Stop block sync
  await runningNode.blockSync.stop();

  // 3. Stop peer manager
  await runningNode.peerManager.stop();

  // 3b. Close proxy manager (tears down Tor hidden service, ends I2P SAM
  // session). Best-effort: never block shutdown on a hung proxy peer.
  if (runningNode.proxyManager) {
    try {
      await runningNode.proxyManager.close();
    } catch (err) {
      console.error("Failed to close proxy manager:", (err as Error).message);
    }
  }

  // 4. Save fee estimates
  try {
    const serialized = runningNode.feeEstimator.serialize();
    await Bun.write(runningNode.feeEstimatesPath, serialized);
    console.log(`Fee estimates saved to ${runningNode.feeEstimatesPath}`);
  } catch (e) {
    console.error("Failed to save fee estimates:", e);
  }

  // 4b. Persist mempool to <datadir>/mempool.dat (Core-compatible v2).
  // Best-effort: a failed dump must never block shutdown — the worst
  // case is a cold start with an empty mempool.
  try {
    const dumped = await dumpMempool(runningNode.mempool, runningNode.datadir);
    console.log(
      `Mempool persisted to ${dumped.path} (${dumped.count} txs, ${dumped.bytes} bytes)`
    );
  } catch (e) {
    console.error("Failed to dump mempool:", e);
  }

  // 4c. Persist every loaded wallet (atomic + durable). Best-effort: a failed
  // wallet flush must never block shutdown, but on a clean stop this is the
  // last-chance save so nothing accumulated since the last debounced flush is
  // lost. Pre-fix this step did not exist and the wallet was never saved here.
  try {
    await runningNode.walletManager.flushAll();
    const n = runningNode.walletManager.getWalletCount();
    if (n > 0) {
      console.log(`Persisted ${n} wallet(s) to disk`);
    }
  } catch (e) {
    console.error("Failed to persist wallets:", e);
  }

  // 5. Flush UTXO cache — never after AbortNode (gate 6: the in-memory view
  // may be exactly what could not be made durable).
  if (isFatal()) {
    console.error(`[shutdown] FATAL error latched (${fatalMessage()}) — skipping the UTXO flush`);
  } else {
    const utxo = runningNode.chainState.getUTXOManager();
    await utxo.flush();
  }

  // 6. Close database
  await runningNode.db.close();

  // 7. Remove PID file (best-effort).
  removePidFileSync(activePidPath);
  activePidPath = null;

  console.log("Shutdown complete.");
  runningNode = null;
  // Gate 6: exit non-zero after AbortNode (systemd Restart=on-failure).
  process.exit(isFatal() ? 1 : 0);
}

/**
 * Basic-auth header value for the CLI client, as bitcoin-cli picks it:
 * the configured -rpcuser/-rpcpassword if both are set, else the node's
 * <datadir>/.cookie.
 */
function rpcClientAuth(config: NodeConfig): string {
  let credentials: string;
  if (config.rpcUser && config.rpcPassword) {
    credentials = `${config.rpcUser}:${config.rpcPassword}`;
  } else {
    const cookiePath = path.join(config.datadir, ".cookie");
    try {
      credentials = fs.readFileSync(cookiePath, "utf8").trim();
    } catch {
      throw new Error(
        `Could not locate RPC credentials. No authentication cookie could be found (${cookiePath}), and no rpcpassword is set.`
      );
    }
  }
  return Buffer.from(credentials).toString("base64");
}

/**
 * Send an RPC request to the running node.
 */
async function rpcCall(
  config: NodeConfig,
  method: string,
  params: unknown[] = []
): Promise<unknown> {
  const url = `http://127.0.0.1:${config.rpcPort}/`;
  const auth = rpcClientAuth(config);

  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method,
    params,
  });

  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Basic ${auth}`,
    },
    body,
  });

  const result = (await response.json()) as {
    result?: unknown;
    error?: { code: number; message: string };
  };

  if (result.error) {
    throw new Error(`RPC error (${result.error.code}): ${result.error.message}`);
  }

  return result.result;
}

/**
 * Format an RPC request for display (debugging).
 */
export function formatRpcRequest(
  config: NodeConfig,
  method: string,
  params: unknown[] = []
): { url: string; headers: Record<string, string>; body: string } {
  const url = `http://127.0.0.1:${config.rpcPort}/`;
  const auth = rpcClientAuth(config);

  return {
    url,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Basic ${auth}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method,
      params,
    }),
  };
}

/**
 * Execute the stop command.
 */
async function cmdStop(config: NodeConfig): Promise<void> {
  try {
    const result = await rpcCall(config, "stop");
    console.log(result);
  } catch (err) {
    console.error("Failed to stop node:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Execute the getinfo command.
 */
async function cmdGetInfo(config: NodeConfig): Promise<void> {
  try {
    const result = await rpcCall(config, "getblockchaininfo");
    console.log(JSON.stringify(result, null, 2));
  } catch (err) {
    console.error("Failed to get info:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Execute the getblock command.
 */
async function cmdGetBlock(config: NodeConfig, args: string[]): Promise<void> {
  if (args.length < 1) {
    console.error("Usage: hotbuns getblock <hash> [verbosity]");
    process.exit(1);
  }

  const hash = args[0];
  const verbosity = args[1] ? parseInt(args[1], 10) : 1;

  try {
    const result = await rpcCall(config, "getblock", [hash, verbosity]);
    console.log(JSON.stringify(result, null, 2));
  } catch (err) {
    console.error("Failed to get block:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Execute the sendrawtransaction command.
 */
async function cmdSendRawTransaction(
  config: NodeConfig,
  args: string[]
): Promise<void> {
  if (args.length < 1) {
    console.error("Usage: hotbuns sendrawtransaction <hex>");
    process.exit(1);
  }

  const hex = args[0];

  try {
    const result = await rpcCall(config, "sendrawtransaction", [hex]);
    console.log(result);
  } catch (err) {
    console.error("Failed to send transaction:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Execute wallet create command.
 */
async function cmdWalletCreate(config: NodeConfig, args: string[]): Promise<void> {
  let password = "";

  // Parse --password flag
  for (const arg of args) {
    if (arg.startsWith("--password=")) {
      password = arg.slice("--password=".length);
    }
  }

  if (!password) {
    console.error("Usage: hotbuns wallet create --password=<password>");
    process.exit(1);
  }

  // Ensure datadir exists
  await fs.promises.mkdir(config.datadir, { recursive: true });

  // Check if wallet already exists
  const walletPath = path.join(config.datadir, "wallet.dat");
  const walletFile = Bun.file(walletPath);
  if (await walletFile.exists()) {
    console.error("Wallet already exists at", walletPath);
    process.exit(1);
  }

  // Create new wallet
  const walletConfig = {
    datadir: config.datadir,
    network: config.network as "mainnet" | "testnet" | "regtest",
  };

  const wallet = Wallet.create(walletConfig);

  // Save encrypted
  await wallet.save(password);

  // Get first address
  const address = wallet.getNewAddress();

  console.log("Wallet created successfully!");
  console.log("First receive address:", address);
  console.log("\nIMPORTANT: Back up your wallet file at", walletPath);
}

/**
 * Execute wallet getaddress command.
 */
async function cmdWalletGetAddress(
  config: NodeConfig,
  args: string[]
): Promise<void> {
  let password = "";

  for (const arg of args) {
    if (arg.startsWith("--password=")) {
      password = arg.slice("--password=".length);
    }
  }

  if (!password) {
    console.error("Usage: hotbuns wallet getaddress --password=<password>");
    process.exit(1);
  }

  const walletConfig = {
    datadir: config.datadir,
    network: config.network as "mainnet" | "testnet" | "regtest",
  };

  try {
    const wallet = await Wallet.load(walletConfig, password);
    const address = wallet.getNewAddress();
    await wallet.save(password);
    console.log(address);
  } catch (err) {
    console.error("Failed to get address:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Execute wallet getbalance command.
 */
async function cmdWalletGetBalance(
  config: NodeConfig,
  args: string[]
): Promise<void> {
  let password = "";

  for (const arg of args) {
    if (arg.startsWith("--password=")) {
      password = arg.slice("--password=".length);
    }
  }

  if (!password) {
    console.error("Usage: hotbuns wallet getbalance --password=<password>");
    process.exit(1);
  }

  const walletConfig = {
    datadir: config.datadir,
    network: config.network as "mainnet" | "testnet" | "regtest",
  };

  try {
    const wallet = await Wallet.load(walletConfig, password);
    const balance = wallet.getBalance();

    const formatBtc = (sats: bigint): string => {
      const btc = Number(sats) / 100_000_000;
      return btc.toFixed(8);
    };

    console.log(`Confirmed: ${formatBtc(balance.confirmed)} BTC`);
    console.log(`Unconfirmed: ${formatBtc(balance.unconfirmed)} BTC`);
    console.log(`Total: ${formatBtc(balance.total)} BTC`);
  } catch (err) {
    console.error("Failed to get balance:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Execute wallet send command.
 */
async function cmdWalletSend(config: NodeConfig, args: string[]): Promise<void> {
  let password = "";
  let feeRate = 1; // Default 1 sat/vB
  const positionalArgs: string[] = [];

  for (const arg of args) {
    if (arg.startsWith("--password=")) {
      password = arg.slice("--password=".length);
    } else if (arg.startsWith("--fee-rate=")) {
      feeRate = parseInt(arg.slice("--fee-rate=".length), 10);
    } else {
      positionalArgs.push(arg);
    }
  }

  if (!password || positionalArgs.length < 2) {
    console.error(
      "Usage: hotbuns wallet send <address> <amount> --password=<password> [--fee-rate=N]"
    );
    process.exit(1);
  }

  const address = positionalArgs[0];
  const amount = Math.round(parseFloat(positionalArgs[1]) * 100_000_000); // Convert BTC to sats

  if (isNaN(amount) || amount <= 0) {
    console.error("Invalid amount");
    process.exit(1);
  }

  const walletConfig = {
    datadir: config.datadir,
    network: config.network as "mainnet" | "testnet" | "regtest",
  };

  try {
    const wallet = await Wallet.load(walletConfig, password);

    // Create transaction
    const tx = wallet.createTransaction(
      [{ address, amount: BigInt(amount) }],
      feeRate
    );

    // Serialize transaction
    const { serializeTx, getTxId } = await import("../validation/tx.js");
    const rawTx = serializeTx(tx, true);
    const txid = getTxId(tx);

    console.log("Transaction created!");
    console.log("TXID:", txid.toString("hex"));
    console.log("Raw hex:", rawTx.toString("hex"));
    console.log("\nBroadcast with: hotbuns sendrawtransaction", rawTx.toString("hex"));

    // Save wallet (address indices updated)
    await wallet.save(password);
  } catch (err) {
    console.error("Failed to send:", (err as Error).message);
    process.exit(1);
  }
}

/**
 * Print help message.
 */
function printHelp(): void {
  console.log(`hotbuns v0.1.0 - Bitcoin full node in TypeScript (Bun)

USAGE:
  hotbuns <command> [options]

COMMANDS:
  start                 Start the node (default)
  stop                  Stop the running node
  getinfo               Get blockchain info
  getblock <hash>       Get block by hash
  sendrawtransaction <hex>  Send a raw transaction

  wallet create         Create a new wallet
  wallet getaddress     Get a new receive address
  wallet getbalance     Get wallet balance
  wallet send <addr> <amount>  Send bitcoin

OPTIONS:
  --datadir=<path>      Data directory (default: ~/.hotbuns)
  --conf=<file>         Config file path (default: <datadir>/hotbuns.conf)
  --network=<net>       Network: mainnet, testnet, testnet4, regtest (default: mainnet)
  --rpc-port=<port>     RPC port (default: 8332/18332/18443)
  --rest                Enable read-only REST API (default: off; Core parity)
  --rest-port=<port>    REST port when --rest is set (default: rpcPort+1)
  --blockfilterindex    Enable BIP-157/158 compact block filter index (default: off)
  --metrics-port=<port> Prometheus metrics port (default: 9332, 0 = disabled)
  --rpc-user=<user>     RPC username (default: none; cookie auth only)
  --rpc-password=<pass> RPC password (default: none; cookie auth only)
  --rpc-tls-cert=<path> PEM cert for HTTPS RPC (pair with --rpc-tls-key)
  --rpc-tls-key=<path>  PEM key for HTTPS RPC (pair with --rpc-tls-cert)
  --max-outbound=<n>    Max outbound connections (default: 8)
  --log-level=<level>   Log level: debug, info, warn, error (default: info)
  --debug=<cat>         Enable debug logging for category (repeatable; 'all'/'1' = every category, 'none'/'0' = off)
  --printtoconsole      Force log output to stdout/stderr
  --connect=<host:port> Connect ONLY to this peer (repeatable); disables DNS seeding + auto-outbound dialing
  --nodnsseed           Disable DNS seed resolution (alias: --dnsseed=0)
  --externalip=<ip>[:port]  Advertise this public address to peers (repeatable / comma-separated; bare IP = P2P port). Implies --discover=0 unless --discover is given
  --discover[=0|1]      Learn own public address from outbound peers' view of us (default: 1 unless --externalip)
  --proxy=<host:port>   Route outbound connections through SOCKS5 proxy
  --onion=<host:port>   Dedicated SOCKS5 proxy for .onion (overrides --proxy)
  --i2psam=<host:port>  I2P SAM v3.1 bridge endpoint
  --cjdnsreachable      Opt in to outbound CJDNS (fc00::/8) connects
  --prune=<n>           Prune block storage to n MiB (0=disabled, 1=manual via RPC, ≥550=auto)
  --dbcache=<n>         UTXO cache size in MiB (default: 512)
  --maxmempool=<n>      Mempool size limit in MB (default: 300)
  --load-snapshot=<path> Load Bitcoin Core-format UTXO snapshot (assumeutxo)
  --daemon              Fork to background and detach (re-execs self under Bun)
  --supervise           Parent watches the node; SIGSEGV/SIGILL is CRASHED (not 'behind') and the child restarts to resume
  --supervise-restarts=<N>  Restarts after a hard crash (default 3; 0 = report CRASHED and exit)
  --pid=<file>          PID file path (default: <datadir>/hotbuns.pid; '' to disable)
  --ready-fd=<N>        Write 'ready\\n' to this fd once startup completes
  --password=<pass>     Wallet password (for wallet commands)
  --fee-rate=<n>        Fee rate in sat/vB (for wallet send)
  --help                Show this help message

EXAMPLES:
  hotbuns start --network=testnet
  hotbuns getinfo --rpc-port=18332 --rpc-user=alice --rpc-password=<secret>
  hotbuns wallet create --password=mysecret
  hotbuns wallet send bc1q... 0.01 --password=mysecret --fee-rate=5
`);
}

/**
 * Main entry point for the CLI.
 */
export async function main(): Promise<void> {
  const { command, config, args } = parseArgs(Bun.argv);

  // Handle help first
  if (command === "help" || command === "--help") {
    printHelp();
    return;
  }

  // --supervise / HOTBUNS_SUPERVISE=1: wrap `start` in a parent that
  // classifies a Bun SIGSEGV as CRASHED (not "behind") and restarts.
  const envSupervise = process.env.HOTBUNS_SUPERVISE;
  const wantSupervise =
    command === "start" &&
    !config.internalSupervisedChild &&
    (config.supervise === true ||
      envSupervise === "1" ||
      envSupervise === "true");
  if (wantSupervise) {
    const code = await runSupervisorFromArgv(Bun.argv, {
      maxRestarts: config.superviseRestarts ?? 3,
    });
    process.exit(code);
  }

  // Route to appropriate command handler
  switch (command) {
    case "start":
      await startNode(config);
      // Keep process running (event loop will keep it alive)
      break;

    case "stop":
      await cmdStop(config);
      break;

    case "getinfo":
      await cmdGetInfo(config);
      break;

    case "getblock":
      await cmdGetBlock(config, args);
      break;

    case "sendrawtransaction":
      await cmdSendRawTransaction(config, args);
      break;

    case "wallet":
      // Wallet subcommands
      if (args.length === 0) {
        console.error("Usage: hotbuns wallet <create|getaddress|getbalance|send>");
        process.exit(1);
      }

      const subcommand = args[0];
      const subargs = args.slice(1);

      switch (subcommand) {
        case "create":
          await cmdWalletCreate(config, subargs);
          break;
        case "getaddress":
          await cmdWalletGetAddress(config, subargs);
          break;
        case "getbalance":
          await cmdWalletGetBalance(config, subargs);
          break;
        case "send":
          await cmdWalletSend(config, subargs);
          break;
        default:
          console.error("Unknown wallet command:", subcommand);
          process.exit(1);
      }
      break;

    default:
      console.error(`Unknown command: ${command}`);
      console.error("Run 'hotbuns --help' for usage information.");
      process.exit(1);
  }
}
