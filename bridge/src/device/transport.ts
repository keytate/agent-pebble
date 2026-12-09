import { constants } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { createServer, type Socket } from "node:net";
import { createServer as createTlsServer, TLSSocket } from "node:tls";
import { WebSocket, WebSocketServer } from "ws";
import { DEVICE_PATH, FRAME_BYTES } from "../core/protocol.js";
import { type DeviceRegistry, type Principal, V2_ID } from "./registry.js";

export const DEVICE_CIPHER = "ECDHE-PSK-CHACHA20-POLY1305";
const ADMISSION_MS = 10_000;

export class AdmissionSlots {
  private total = 0;
  private readonly counts = new Map<string, number>();

  acquire(ip: string): (() => void) | undefined {
    const count = this.counts.get(ip) ?? 0;
    if (count >= 4 || this.total >= 16) return;
    this.counts.set(ip, count + 1);
    this.total++;
    return () => {
      const remaining = this.counts.get(ip)! - 1;
      if (remaining) this.counts.set(ip, remaining);
      else this.counts.delete(ip);
      this.total--;
    };
  }
}

export class DeviceTransport {
  private readonly tcp = createServer((socket) => this.admit(socket));
  private readonly http = createHttpServer({ maxHeaderSize: 4096 }, (_req, res) => res.writeHead(404).end());
  private readonly ws = new WebSocketServer({ noServer: true, maxPayload: FRAME_BYTES, perMessageDeflate: false });
  private readonly principals = new WeakMap<TLSSocket, Principal>();
  private readonly connections = new Set<Socket>();
  private readonly admissions = new Map<string, () => void>();
  private readonly slots = new AdmissionSlots();
  private readonly tls = createTlsServer({
    minVersion: "TLSv1.2", maxVersion: "TLSv1.2",
    ciphers: DEVICE_CIPHER, ecdhCurve: "X25519MLKEM768:X25519",
    handshakeTimeout: ADMISSION_MS,
    secureOptions: constants.SSL_OP_NO_TICKET | constants.SSL_OP_NO_RENEGOTIATION,
    pskCallback: (socket, id) => {
      try {
        if (!V2_ID.test(id)) return null;
        const device = this.registry.snapshot().devices.get(id);
        if (!device || "legacy" in device) return null;
        this.principals.set(socket, { id, generation: device.generation, key: device.k_link });
        return Buffer.from(device.k_link, "hex");
      } catch {
        return null;
      }
    },
  });

  constructor(
    private readonly registry: DeviceRegistry,
    private readonly legacy: ReadonlySet<string>,
    connect: (socket: WebSocket, principal: Principal, host?: string) => void,
  ) {
    this.tls.on("secureConnection", (socket) => {
      if (!this.principals.has(socket) || socket.getProtocol() !== "TLSv1.2" ||
          socket.getCipher().name !== DEVICE_CIPHER || socket.isSessionReused()) {
        socket.destroy();
        return;
      }
      socket.disableRenegotiation();
      socket.on("error", () => socket.destroy());
      this.http.emit("connection", socket);
    });
    this.http.on("upgrade", (request, socket, head) => {
      const peer = request.socket;
      const admission = this.admissions.get(this.connectionKey(peer));
      if (!admission ||
          request.url !== DEVICE_PATH || request.method !== "GET") {
        socket.destroy();
        return;
      }
      let principal: Principal | undefined;
      try {
        principal = peer instanceof TLSSocket ? this.principals.get(peer)
          : this.registry.authenticateLegacy(request.headers.authorization, this.legacy);
        if (principal && !this.registry.authorize(principal)) principal = undefined;
      } catch {
        // A broken registry cannot authorize an upgrade.
      }
      if (!principal) {
        socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        return;
      }
      const authenticated = principal;
      this.ws.handleUpgrade(request, socket, head, (client) => {
        admission();
        connect(client, authenticated, peer.remoteAddress?.replace(/^::ffff:/u, ""));
      });
    });
  }

  private admit(socket: Socket): void {
    const ip = socket.remoteAddress;
    const releaseSlot = ip && socket.remotePort ? this.slots.acquire(ip) : undefined;
    if (!releaseSlot) {
      socket.destroy();
      return;
    }
    this.connections.add(socket);
    const timer = setTimeout(() => socket.destroy(), ADMISSION_MS);
    const key = this.connectionKey(socket);
    const release = () => {
      if (!this.admissions.delete(key)) return;
      clearTimeout(timer);
      releaseSlot();
    };
    this.admissions.set(key, release);
    socket.once("close", () => { release(); this.connections.delete(socket); });
    socket.on("error", () => socket.destroy());
    if (!this.legacy.size) {
      this.tls.emit("connection", socket);
      return;
    }

    // Both protocols share the port only during migration. TLS ClientHello starts
    // with a handshake record. A legacy WebSocket upgrade starts with GET.
    const sniff = () => {
      const first: Buffer | null = socket.read(1);
      if (!first) return;
      socket.off("readable", sniff);
      socket.unshift(first);
      if (first[0] === 0x16) this.tls.emit("connection", socket);
      else if (first[0] === 0x47) this.http.emit("connection", socket);
      else socket.destroy();
    };
    socket.on("readable", sniff);
  }

  private connectionKey(socket: Socket): string {
    return JSON.stringify([socket.remoteAddress, socket.remotePort, socket.localAddress, socket.localPort]);
  }

  async start(port: number, host?: string): Promise<number> {
    await new Promise<void>((resolve, reject) => {
      this.tcp.once("error", reject);
      this.tcp.listen(port, host, () => { this.tcp.off("error", reject); resolve(); });
    });
    const address = this.tcp.address();
    if (!address || typeof address === "string") throw new Error("Invalid device listening address");
    return address.port;
  }

  async close(): Promise<void> {
    for (const socket of this.connections) socket.destroy();
    this.ws.close();
    if (this.tcp.listening) await new Promise<void>((resolve) => this.tcp.close(() => resolve()));
  }
}
