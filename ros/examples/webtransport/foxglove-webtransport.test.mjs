import assert from 'node:assert/strict';
import test from 'node:test';
import { FoxgloveWebTransport } from './foxglove-webtransport.mjs';

const enc = new TextEncoder();
const dec = new TextDecoder();
const flush = () => new Promise(resolve => setImmediate(resolve));
const token = 'ff'.repeat(32);
const id = 0x12345678;
const session = '18364758544493064720';
const advertise = JSON.stringify({ op: 'advertise', channels: [{ id, topic: '/example', encoding: 'cdr', schemaName: 'std_msgs/msg/String' }] });
const ack = JSON.stringify({ op: 'wt_advertised', channelIds: [id] });
const command = Uint8Array.of(1, 0x78, 0x56, 0x34, 0x12, 0, 1, 0, 0, 65);

function frame(kind, payload) {
  const bytes = typeof payload === 'string' ? enc.encode(payload) : payload;
  const out = new Uint8Array(5 + bytes.length);
  out[0] = kind;
  new DataView(out.buffer).setUint32(1, bytes.length);
  out.set(bytes, 5);
  return out;
}

function fixture() {
  let incoming, dgIncoming, time = 1000, isClosed = false;
  const reliable = [], datagrams = [], timers = new Map();
  const native = {
    ready: Promise.resolve(), closed: new Promise(() => {}), reliability: 'supports-unreliable',
    close() { isClosed = true; },
    datagrams: {
      readable: new ReadableStream({ start(c) { dgIncoming = c; } }),
      createWritable() { return new WritableStream({ write(item) { datagrams.push(item); } }); },
      maxDatagramSize: 1450,
    },
    async createBidirectionalStream() {
      return {
        readable: new ReadableStream({ start(c) { incoming = c; } }),
        writable: new WritableStream({ write(item) { reliable.push(item); } }),
      };
    },
  };
  const sock = new FoxgloveWebTransport('https://test.example/wt', { token, transportOptions: { requireUnreliable: true } }, {
    openTransport(url, options) {
      assert.equal(url, 'https://test.example/wt');
      assert.equal(options.requireUnreliable, true);
      return native;
    },
    now: () => time,
    schedule(fn, ms) { timers.set(fn, ms); return fn; },
    cancel(fn) { timers.delete(fn); },
  });
  return {
    sock, native, reliable, datagrams, timers, closed: () => isClosed,
    receive(data) { incoming.enqueue(data); },
    tick(ms) {
      const task = [...timers].find(([, delay]) => delay === ms)?.[0];
      assert(task);
      timers.delete(task);
      task();
    },
    setTime(t) { time = t; },
    async clock(server, elapsed = 2) {
      const { op, id } = JSON.parse(dec.decode(datagrams.at(-1)));
      assert.equal(op, 'clock');
      time += elapsed;
      dgIncoming.enqueue(enc.encode(JSON.stringify({ op, id, clock_ms: server })));
      await flush();
    },
    async open(enabled = true) {
      await flush();
      this.receive(frame(1, JSON.stringify({op:'wt_ready',datagramPublish:enabled,commandSession:session})));
      await flush();
      assert.equal(sock.readyState, FoxgloveWebTransport.OPEN);
    },
    async register() {
      sock.send(advertise);
      this.receive(frame(1, ack));
      await flush();
      assert(sock.isAdvertised(id));
    },
  };
}

test('bounded stream framing handles split and coalesced frames, control writes and ready authentication', async () => {
  const f = fixture();
  const events = [];
  f.sock.onopen = () => events.push('open');
  f.sock.addEventListener('message', event => events.push(event.data));
  await flush();
  assert.deepEqual(f.reliable, [frame(1, JSON.stringify({op:'wt_auth',token}))]);
  const ready = frame(1, '{"op":"wt_ready"}'), text = frame(1, '日本語'), bin = frame(2, Uint8Array.of(1, 2));
  const combined = Uint8Array.from([...ready, ...text, ...bin, ...frame(1, '')]);
  f.receive(combined.slice(0, 2));
  f.receive(combined.slice(2, 8));
  f.receive(combined.slice(8));
  await flush();
  assert.equal(events[0], 'open');
  assert.equal(events[1], '日本語');
  assert.deepEqual(new Uint8Array(events[2]), Uint8Array.of(1, 2));
  assert.equal(events[3], '');
  f.sock.send('setup');
  assert.equal(f.sock.bufferedAmount, 10);
  assert.throws(() => f.sock.send(command), /sendCommand/);
  await flush();
  assert.deepEqual(f.reliable.at(-1), frame(1, 'setup'));
  assert.equal(f.sock.bufferedAmount, 0);
  f.sock.close();
  assert.equal(f.timers.size, 0);
});

test('clock-proven commands keep complete little-endian Foxglove bytes and big-endian freshness header', async () => {
  const f = fixture();
  await f.open();
  await f.register();
  assert.equal(f.sock.sendCommand(command, 1000), false);
  await f.clock(10001);
  assert.equal(f.sock.sendCommand(command, undefined), false);
  assert.equal(f.sock.sendCommand(command, 1003), false);
  assert.equal(f.sock.sendCommand(command, 1001), true);
  await flush();
  const wire = f.datagrams.at(-1);
  const view = new DataView(wire.buffer);
  assert.deepEqual([...wire.slice(0, 2)], [0x43, 5]);
  assert.equal(view.getBigUint64(2), BigInt(session));
  assert.equal(view.getUint32(10), 1);
  assert.equal(view.getBigUint64(14), 10098n);
  assert.deepEqual(wire.slice(22), command);
  assert.equal(f.sock.sendCommand(command, 1001), false);
  f.native.datagrams.maxDatagramSize = 16;
  assert.equal(f.sock.sendCommand(command, 1002), false);
  assert.equal(f.sock.lastSequence, 1);
  assert.equal(f.datagrams.length, 2);
  f.sock.close();
});

test('ten-second holdover drops stale samples, admits fresh samples, expires safely and reacquires', async () => {
  const f = fixture();
  await f.open();
  await f.register();
  await f.clock(10001);
  f.setTime(11002);
  assert.equal(f.sock.sendCommand(command, 10902), false);
  assert.equal(f.sock.sendCommand(command, 11002), true);
  await flush();
  f.setTime(16003);
  assert.equal(f.sock.sendCommand(command, 16003), false);
  f.tick(500);
  await flush();
  await f.clock(25004);
  assert.equal(f.sock.sendCommand(command, 16005), true);
  f.sock.close();
});

test('contradictory clock sample blocks until fresh observation and malformed auth closes', async () => {
  const f = fixture();
  await f.open();
  await f.register();
  await f.clock(10001);
  f.setTime(1500);
  f.tick(500);
  await flush();
  await f.clock(50000);
  assert.equal(f.sock.sendCommand(command, 1502), false);
  f.setTime(2000);
  f.tick(500);
  await flush();
  await f.clock(11001);
  assert.equal(f.sock.sendCommand(command, 2002), true);
  f.sock.close();
  const bad = fixture();
  await flush();
  bad.receive(frame(2, Uint8Array.of(0, 1)));
  await flush();
  assert.equal(bad.sock.readyState, FoxgloveWebTransport.CLOSED);
  assert(bad.closed());
});

test('oversized inbound frame rejected using its header before payload allocation', async () => {
  const f = fixture();
  await f.open();
  await f.register();
  f.receive(Uint8Array.of(1, 255, 255, 255, 255));
  await flush();
  assert(f.closed());
  assert.equal(f.sock.sendCommand(command, 1001), false);
});

test('subscription-only sessions perform no clock probes or command writes', async () => {
  const f = fixture();
  await f.open(false);
  assert.equal(f.sock.datagramPublish, false);
  f.sock.send(JSON.stringify({op:'subscribe',subscriptions:[{id:1,channelId:2}]}));
  assert.equal(f.sock.sendCommand(command, 1000), false);
  assert.equal(f.datagrams.length, 0);
  f.sock.close();
});

test('publishing requires a matching ACK and ends as soon as unadvertise is sent', async () => {
  const f = fixture();
  await f.open();
  await f.clock(10001);
  f.receive(frame(1, ack)); // Unsolicited ACK.
  await flush();
  assert.equal(f.sock.isAdvertised(id), false);
  f.sock.send(advertise);
  assert.equal(f.sock.sendCommand(command, 1001), false);
  await flush();
  f.receive(frame(1, ack));
  await flush();
  assert(f.sock.sendCommand(command, 1002));
  f.sock.send(JSON.stringify({op:'unadvertise',channelIds:[id]}));
  f.receive(frame(1, ack));
  await flush();
  assert.equal(f.sock.isAdvertised(id), false);
  assert.throws(() => f.sock.send(advertise), /new client channel ID/);
  f.setTime(1004);
  assert.equal(f.sock.sendCommand(command, 1004), false);
  f.sock.close();
});

test('an enabled session requires a decimal u64 binding', async () => {
  for (const commandSession of [undefined, 42, '-1', '18446744073709551616']) {
    const f = fixture();
    await flush();
    f.receive(frame(1, JSON.stringify({op:'wt_ready',datagramPublish:true,commandSession})));
    await flush();
    assert(f.closed());
  }
});

test('applies each acknowledged deadline to its own wire expiry and stale-input check', async () => {
  const f = fixture();
  await f.open();
  const ids = [1, 2];
  f.sock.send(JSON.stringify({ op: 'advertise', channels: ids.map(id => ({ id })) }));
  f.receive(frame(1, JSON.stringify({ op: 'wt_advertised', channelIds: ids, deadlinesMs: { 1: 250, 2: 60 } })));
  await flush();
  await f.clock(10001);
  const makeCommand = id => {
    const data = command.slice();
    new DataView(data.buffer).setUint32(1, id, true);
    return data;
  };
  for (const [id, sample, expiry] of [[1, 1002, 10249n], [2, 1003, 10060n]]) {
    f.setTime(sample);
    assert(f.sock.sendCommand(makeCommand(id), sample));
    await flush();
    assert.equal(new DataView(f.datagrams.at(-1).buffer).getBigUint64(14), expiry);
  }
  f.setTime(1200);
  assert.equal(f.sock.sendCommand(makeCommand(2), 1100), false);
  assert.equal(f.sock.sendCommand(makeCommand(1), 1101), true);
  f.sock.close();
});

test('malformed or missing channel limits never activate that channel through the legacy default', async () => {
  const f = fixture();
  await f.open();
  const ids = [1, 2, 3, 4, 5, 6, 7, 8, 9];
  f.sock.send(JSON.stringify({ op: 'advertise', channels: ids.map(id => ({ id })) }));
  const op = 'wt_advertised';
  const deadlinesMs = { 1: 1, 2: 4294967295, 3: 0, 4: 1.5, 5: '60', 6: 4294967296 };
  f.receive(frame(1, JSON.stringify({ op, channelIds: ids.slice(0, 7), deadlinesMs })));
  await flush();
  f.receive(frame(1, JSON.stringify({ op, channelIds: [8], deadlinesMs: null })));
  await flush();
  f.receive(frame(1, JSON.stringify({ op, channelIds: [9], deadlinesMs: [60] })));
  await flush();
  f.receive(frame(1, JSON.stringify({ op, channelIds: ids })));
  await flush();
  assert.deepEqual(ids.filter(id => f.sock.isAdvertised(id)), [1, 2]);
  f.sock.close();
});

test('unlimited datagrams carry zero expiry without a clock sample and retain single-use inputs', async () => {
  const f = fixture();
  await f.open();
  f.sock.send(advertise);
  f.receive(frame(1, JSON.stringify({ op: 'wt_advertised', channelIds: [id], deadlinesMs: { [id]: null } })));
  await flush();
  assert(f.sock.isAdvertised(id));
  f.setTime(20000);
  assert(f.sock.sendCommand(command, 1001));
  assert.equal(f.sock.sendCommand(command, 1002), false); // Previous write still pending.
  await flush();
  const wire = f.datagrams.at(-1), header = new DataView(wire.buffer);
  assert.equal(header.getBigUint64(2), BigInt(session));
  assert.equal(header.getUint32(10), 1);
  assert.equal(header.getBigUint64(14), 0n);
  assert.deepEqual(wire.slice(22), command);
  assert.equal(f.sock.sendCommand(command, 1002), false);
  assert.equal(f.sock.lastSequence, 1);
  f.sock.close();
});
