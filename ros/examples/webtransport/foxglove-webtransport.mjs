const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const SERVER_FRAME_LIMIT = 16 * 1024 * 1024;
const CONTROL_LIMIT = 16 * 1024;
const DATAGRAM_LIMIT = 512;
const CLOCK_HOLDOVER_MS = 15_000;
const CLOCK_DRIFT = 0.002;

function channelDeadline(message, id) {
  if (!Object.hasOwn(message, 'deadlinesMs')) return 100;
  const limits = message.deadlinesMs;
  if (!limits || typeof limits !== 'object' || Array.isArray(limits) || !Object.hasOwn(limits, id)) return 'invalid';
  const ms = limits[id];
  if (ms === null) return 0; // An explicit null requests an unlimited command.
  return Number.isInteger(ms) && ms >= 1 && ms <= 0xffffffff ? ms : 'invalid';
}

function asBytes(value) {
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw TypeError('Expected an ArrayBuffer or typed array');
}

function streamFrame(kind, bytes) {
  if (bytes.length > CONTROL_LIMIT) throw RangeError('Foxglove stream frame too large');
  const frame = new Uint8Array(5 + bytes.length);
  frame[0] = kind;
  new DataView(frame.buffer).setUint32(1, bytes.length);
  frame.set(bytes, 5);
  return frame;
}

// A QUIC stream read can contain part of a header or several complete frames.
async function readFrames(reader, accept) {
  const header = new Uint8Array(5);
  let payload, used = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      if (used || payload) throw Error('Truncated Foxglove stream frame');
      return;
    }
    let offset = 0;
    while (offset < value.length) {
      const target = payload ?? header;
      const count = Math.min(target.length - used, value.length - offset);
      target.set(value.subarray(offset, offset + count), used);
      offset += count;
      used += count;
      if (used !== target.length) continue;
      used = 0;
      if (!payload) {
        const length = new DataView(header.buffer).getUint32(1);
        if ((header[0] !== 1 && header[0] !== 2) || length > SERVER_FRAME_LIMIT) throw Error('Invalid Foxglove stream frame');
        payload = new Uint8Array(length);
        if (length) continue;
      }
      accept(header[0] === 1 ? decoder.decode(payload) : payload.buffer);
      payload = undefined;
    }
  }
}

export class FoxgloveWebTransport extends EventTarget {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  binaryType = 'arraybuffer';
  onopen = null;
  onmessage = null;
  onerror = null;
  onclose = null;
  #state = 0;
  #session;
  #channels = new Map();
  #sequence = 0;
  #buffered = 0;
  #lastSample = -Infinity;
  #probeId = 0;
  #writing = false;
  #transport; #control; #writer; #probe; #bounds; #openedAt; #clockTimer; #connectTimer;
  #now; #schedule; #cancel;

  constructor(url, { token, transportOptions } = {}, {
    openTransport = (endpoint, options) => new WebTransport(endpoint, options),
    now = () => performance.now(),
    schedule = (fn, ms) => globalThis.setTimeout(fn, ms),
    cancel = timer => globalThis.clearTimeout(timer),
  } = {}) {
    super();
    const endpoint = new URL(url);
    if (endpoint.protocol !== 'https:' || endpoint.pathname !== '/wt' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
      throw TypeError('Expected an HTTPS endpoint without embedded credentials');
    }
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/i.test(token)) throw TypeError('Invalid gateway token');
    this.#now = now;
    this.#schedule = schedule;
    this.#cancel = cancel;
    this.#transport = openTransport(endpoint.href, transportOptions);
    this.#transport.closed.then(() => this.#finish(false), () => this.#finish(true));
    this.#connectTimer = schedule(() => this.#finish(true), 8000);
    this.#connect(token).catch(() => this.#finish(true));
  }

  get readyState() { return this.#state; }
  get bufferedAmount() { return this.#buffered; }
  get lastSequence() { return this.#sequence; }
  get datagramPublish() { return this.#state === 1 && this.#session !== undefined; }
  isAdvertised(id) { return this.datagramPublish && Number.isInteger(this.#channels.get(id)); }

  #emit(event) {
    this.dispatchEvent(event);
    this['on' + event.type]?.call(this, event);
  }

  async #connect(token) {
    const transport = this.#transport;
    await transport.ready;
    if (this.#state !== 0) return;
    const stream = await transport.createBidirectionalStream();
    if (this.#state !== 0) return;
    this.#control = stream.writable.getWriter();
    const datagrams = transport.datagrams;
    const reader = stream.readable.getReader();
    await this.#control.write(streamFrame(1, encoder.encode(JSON.stringify({ op: 'wt_auth', token }))));
    await readFrames(reader, data => {
      if (this.#state === 0) {
        const ready = typeof data === 'string' && JSON.parse(data);
        if (ready.op !== 'wt_ready') throw Error('Gateway authentication failed');
        if (ready.datagramPublish === true) {
          if (typeof ready.commandSession !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(ready.commandSession) ||
              BigInt(ready.commandSession) > 0xffffffffffffffffn) throw Error('Invalid command session');
          if (datagrams && transport.reliability !== 'reliable-only') {
            this.#session = BigInt(ready.commandSession);
            this.#writer = (datagrams.createWritable?.() ?? datagrams.writable).getWriter();
            this.#readClock(datagrams.readable.getReader()).catch(() => this.#finish(true));
          }
        }
        this.#cancel(this.#connectTimer);
        this.#openedAt = this.#now();
        this.#state = 1;
        if (this.datagramPublish) this.#sendProbe();
        this.#emit(new Event('open'));
      } else if (this.#state === 1) {
        if (typeof data === 'string' && this.datagramPublish) {
          const message = JSON.parse(data);
          if (message.op === 'wt_advertised') {
            for (const id of message.channelIds) {
              if (this.#channels.get(id) === 'pending') this.#channels.set(id, channelDeadline(message, id));
            }
          }
        }
        this.#emit(new MessageEvent('message', { data }));
      }
    });
    this.#finish(false);
  }

  send(value) {
    if (this.#state !== 1) throw Error('Foxglove stream is not open');
    if (typeof value !== 'string') throw TypeError('Use sendCommand(frame, sampledAt) for client message data');
    const frame = streamFrame(1, encoder.encode(value));
    if (this.#buffered + frame.length > SERVER_FRAME_LIMIT + 5) throw RangeError('Foxglove stream send queue full');
    if (this.datagramPublish) {
      const message = JSON.parse(value);
      if (message.op === 'advertise') {
        const ids = message.channels.map(channel => channel.id);
        if (new Set(ids).size !== ids.length || ids.some(id => !Number.isInteger(id) || id < 0 ||
            id > 0xffffffff || this.#channels.has(id))) throw Error('Use a new client channel ID for each advertisement');
        for (const id of ids) this.#channels.set(id, 'pending');
      } else if (message.op === 'unadvertise') {
        // Retire IDs for this session so delayed ACKs or datagrams cannot target a new publisher.
        for (const id of message.channelIds) if (this.#channels.has(id)) this.#channels.set(id, 'retired');
      }
    }
    this.#buffered += frame.length;
    this.#control.write(frame).catch(() => this.#finish(true)).finally(() => { this.#buffered -= frame.length; });
  }

  #writeDatagram(bytes) {
    this.#writing = true;
    this.#writer.write(bytes).then(() => { this.#writing = false; }, () => this.#finish(true));
  }

  #sendProbe() {
    if (this.#state !== 1) return;
    if (!this.#writing) {
      const id = ++this.#probeId;
      this.#probe = { id, sent: this.#now() };
      this.#writeDatagram(encoder.encode(JSON.stringify({ op: 'clock', id })));
    }
    this.#clockTimer = this.#schedule(() => this.#sendProbe(), 500);
  }

  async #readClock(reader) {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) { this.#finish(false); return; }
      const at = this.#now();
      if (!this.#probe || value.length > DATAGRAM_LIMIT) continue;
      const msg = JSON.parse(decoder.decode(value));
      if (msg.op !== 'clock' || msg.id !== this.#probe.id || !Number.isSafeInteger(msg.clock_ms) || msg.clock_ms < 0) continue;
      const { sent } = this.#probe;
      this.#probe = undefined;
      if (at < sent) { this.#bounds = undefined; continue; }
      // The remote integer tick was sampled sometime between probe send and receipt.
      const margin = (at - sent) * CLOCK_DRIFT;
      let lo = msg.clock_ms - at - margin;
      let hi = msg.clock_ms + 1 - sent + margin;
      if (this.#bounds && at >= this.#bounds.at && at - this.#bounds.at <= CLOCK_HOLDOVER_MS) {
        const drift = (at - this.#bounds.at) * CLOCK_DRIFT;
        lo = Math.max(lo, this.#bounds.lo - drift);
        hi = Math.min(hi, this.#bounds.hi + drift);
      }
      this.#bounds = lo <= hi ? { at, lo, hi } : undefined;
    }
  }

  // sampledAt must come from performance.now() at input capture in the same realm.
  // True records local submission of this unique input. Every invocation is single-shot.
  sendCommand(value, sampledAt) {
    if (!this.datagramPublish) return false;
    const now = this.#now();
    if (!Number.isFinite(sampledAt) || sampledAt < this.#openedAt || sampledAt > now || sampledAt <= this.#lastSample) return false;
    this.#lastSample = sampledAt;
    const bytes = asBytes(value);
    if (bytes.length < 5 || bytes[0] !== 1) throw TypeError('Expected a complete Foxglove client message data frame');
    const channel = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(1, true);
    if (!this.isAdvertised(channel)) return false;
    const maxSize = this.#transport.datagrams.maxDatagramSize;
    if (!Number.isFinite(maxSize) || bytes.length + 22 > Math.min(DATAGRAM_LIMIT, maxSize)) return false;
    if (this.#writing || this.#sequence === 0xffffffff) return false;
    const deadlineMs = this.#channels.get(channel);
    let expires = 0;
    if (deadlineMs > 0) {
      const c = this.#bounds;
      if (!c || now < c.at || now - c.at > CLOCK_HOLDOVER_MS) return false;
      const slack = deadlineMs - 1; // Reserve one millisecond for clock quantization.
      expires = Math.floor(sampledAt + c.lo - Math.abs(sampledAt - c.at) * CLOCK_DRIFT + slack);
      if (!Number.isSafeInteger(expires) || expires <= 0 || expires < slack || now + c.hi + (now - c.at) * CLOCK_DRIFT >= expires) return false;
    }
    const frame = new Uint8Array(22 + bytes.length);
    frame[0] = 0x43;
    frame[1] = 5;
    const header = new DataView(frame.buffer);
    header.setBigUint64(2, this.#session);
    header.setUint32(10, ++this.#sequence);
    header.setBigUint64(14, BigInt(expires));
    frame.set(bytes, 22);
    this.#writeDatagram(frame);
    return true;
  }

  #finish(error) {
    if (this.#state === 3) return;
    this.#state = 3;
    this.#cancel(this.#connectTimer);
    this.#cancel(this.#clockTimer);
    try { this.#transport.close(); } catch {}
    if (error) this.#emit(new Event('error'));
    this.#emit(new Event('close'));
  }

  close() { this.#finish(false); }
}
