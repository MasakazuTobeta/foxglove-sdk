const PROTOCOL = 'foxglove.sdk.v1';
const MAX_FRAME = 512;
const HOLDOVER_MS = 15_000;
const MAX_RELATIVE_DRIFT = 0.002;

function channelDeadline(message, id) {
  if (!Object.hasOwn(message, 'deadlinesMs')) return 100;
  const limits = message.deadlinesMs;
  if (!limits || typeof limits !== 'object' || Array.isArray(limits) || !Object.hasOwn(limits, id)) return 'invalid';
  const ms = limits[id];
  if (ms === null) return 0; // An explicit null requests an unlimited command.
  return Number.isInteger(ms) && ms >= 1 && ms <= 0xffffffff ? ms : 'invalid';
}

function bytesOf(value) {
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw TypeError('Expected an ArrayBuffer or a typed array');
}

/** Foxglove SDK v1 over WSS, with opt-in deadline-checked client publication. */
export class FoxgloveWss extends EventTarget {
  onopen = null;
  onmessage = null;
  onerror = null;
  onclose = null;
  #socket; #now; #schedule; #cancel; #timer; #probe; #bounds; #session; #openedAt;
  #channels = new Map();
  #probeId = 0;
  #sequence = 0;
  #lastSample = -Infinity;

  constructor(url, {
    openSocket = (endpoint, protocol) => new WebSocket(endpoint, protocol),
    now = () => performance.now(),
    schedule = (fn, ms) => globalThis.setTimeout(fn, ms),
    cancel = id => globalThis.clearTimeout(id),
  } = {}) {
    super();
    const endpoint = new URL(url);
    if (endpoint.protocol !== 'wss:' || endpoint.username || endpoint.password || endpoint.hash) throw TypeError('Expected a WSS endpoint');
    this.#now = now;
    this.#schedule = schedule;
    this.#cancel = cancel;
    const socket = this.#socket = openSocket(endpoint.href, PROTOCOL);
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => {
      if (socket.protocol !== PROTOCOL) { this.#protocolError(); return; }
      this.#openedAt = now();
      socket.send('{"op":"command_freshness"}');
      this.#emit(new Event('open'));
    };
    socket.onmessage = ({ data }) => {
      try {
        if (typeof data === 'string') this.#control(JSON.parse(data));
      } catch { this.#protocolError(); return; }
      this.#emit(new MessageEvent('message', { data }));
    };
    socket.onerror = () => this.#emit(new Event('error'));
    socket.onclose = event => {
      this.#cancel(this.#timer);
      this.#session = undefined;
      this.#emit(typeof CloseEvent === 'function' ? new CloseEvent('close', event) : new Event('close'));
    };
  }

  get binaryType() { return 'arraybuffer'; }
  set binaryType(value) { if (value !== 'arraybuffer') throw TypeError('Expected arraybuffer'); }
  get readyState() { return this.#socket.readyState; }
  get bufferedAmount() { return this.#socket.bufferedAmount; }
  get commandSession() { return this.#session?.toString(); }
  get lastSequence() { return this.#sequence; }
  isAdvertised(id) { return this.readyState === 1 && this.#session !== undefined && Number.isInteger(this.#channels.get(id)); }
  close(code, reason) { this.#cancel(this.#timer); this.#socket.close(code, reason); }

  #emit(event) {
    this.dispatchEvent(event);
    this['on' + event.type]?.call(this, event);
  }

  #protocolError() {
    this.close(4000, 'Invalid freshness protocol');
    this.#emit(new Event('error'));
  }

  #control(message) {
    if (message.op === 'command_freshness') {
      const session = message.commandSession;
      if (this.#session !== undefined || typeof session !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(session) ||
          BigInt(session) > 0xffffffffffffffffn) throw Error('Invalid command session');
      this.#session = BigInt(session);
      this.#probeClock();
    } else if (message.op === 'command_advertised' && this.#session !== undefined) {
      for (const id of message.channelIds) {
        if (this.#channels.get(id) === 'pending') this.#channels.set(id, channelDeadline(message, id));
      }
    } else if (message.op === 'clock' && this.#probe && message.id === this.#probe.id) {
      const sent = this.#probe.sent;
      this.#probe = undefined;
      const at = this.#now(), tick = message.clock_ms;
      if (at < sent || !Number.isSafeInteger(tick) || tick < 0) { this.#bounds = undefined; return; }
      // The server sampled its integer clock between the probe's send and receive.
      const margin = (at - sent) * MAX_RELATIVE_DRIFT;
      let lo = tick - at - margin, hi = tick + 1 - sent + margin;
      const old = this.#bounds;
      if (old && at >= old.at && at - old.at <= HOLDOVER_MS) {
        const drift = (at - old.at) * MAX_RELATIVE_DRIFT;
        lo = Math.max(lo, old.lo - drift);
        hi = Math.min(hi, old.hi + drift);
      }
      this.#bounds = lo <= hi ? { at, lo, hi } : undefined;
    }
  }

  #probeClock() {
    if (this.readyState !== 1) return;
    if (this.bufferedAmount === 0) {
      const id = ++this.#probeId;
      this.#probe = { id, sent: this.#now() };
      this.#socket.send(JSON.stringify({ op: 'clock', id }));
    }
    this.#timer = this.#schedule(() => this.#probeClock(), 500);
  }

  send(data) {
    if (this.readyState !== 1) throw Error('WSS is not open');
    if (typeof data !== 'string') {
      const bytes = bytesOf(data);
      if (bytes[0] === 0x43) throw TypeError('Use sendCommand(frame, sampledAt) for a command envelope');
      if (bytes[0] === 1) {
        if (bytes.length < 5) throw TypeError('Incomplete Foxglove client message data');
        const channel = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(1, true);
        if (this.#channels.has(channel) && this.#channels.get(channel) !== 0) {
          throw TypeError('Use sendCommand(frame, sampledAt) for a guarded publication');
        }
      }
      this.#socket.send(bytes);
      return;
    }
    const message = JSON.parse(data);
    if (message.op === 'advertise') {
      const ids = message.channels.map(channel => channel.id);
      if (new Set(ids).size !== ids.length || ids.some(id => !Number.isInteger(id) || id < 0 ||
          id > 0xffffffff || this.#channels.has(id))) throw Error('Use a new client channel ID for each advertisement');
      this.#socket.send(data);
      for (const id of ids) this.#channels.set(id, 'pending');
    } else {
      this.#socket.send(data);
      if (message.op === 'unadvertise') {
        for (const id of message.channelIds) if (this.#channels.has(id)) this.#channels.set(id, 'retired');
      }
    }
  }

  /** sampledAt is performance.now() at input capture. True means queued on the local socket. */
  sendCommand(value, sampledAt) {
    if (this.readyState !== 1) return false;
    const now = this.#now();
    if (!Number.isFinite(sampledAt) || sampledAt < this.#openedAt || sampledAt > now || sampledAt <= this.#lastSample) return false;
    this.#lastSample = sampledAt;
    const bytes = bytesOf(value);
    if (bytes.length < 5 || bytes[0] !== 1) throw TypeError('Expected Foxglove client message data');
    const channel = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(1, true);
    if (!this.isAdvertised(channel) || bytes.length + 22 > MAX_FRAME || this.bufferedAmount !== 0 || this.#sequence === 0xffffffff) return false;
    const deadlineMs = this.#channels.get(channel);
    let expires = 0;
    if (deadlineMs > 0) {
      const c = this.#bounds;
      if (!c || now < c.at || now - c.at > HOLDOVER_MS) return false;
      const slack = deadlineMs - 1; // Reserve one millisecond for clock quantization.
      expires = Math.floor(sampledAt + c.lo - Math.abs(sampledAt - c.at) * MAX_RELATIVE_DRIFT + slack);
      if (!Number.isSafeInteger(expires) || expires <= 0 || expires < slack || now + c.hi + (now - c.at) * MAX_RELATIVE_DRIFT >= expires) return false;
    }
    const frame = new Uint8Array(22 + bytes.length);
    const header = new DataView(frame.buffer);
    frame[0] = 0x43;
    frame[1] = 5;
    header.setBigUint64(2, this.#session);
    header.setUint32(10, this.#sequence + 1);
    header.setBigUint64(14, BigInt(expires));
    frame.set(bytes, 22);
    this.#socket.send(frame);
    this.#sequence++;
    return true;
  }
}
