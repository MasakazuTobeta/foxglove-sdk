import assert from 'node:assert/strict';
import test from 'node:test';
import { FoxgloveWss } from './foxglove-wss.mjs';

const id = 0x12345678;
const session = '18364758544493064720';
const command = Uint8Array.of(1, 0x78, 0x56, 0x34, 0x12, 0, 1, 0, 0, 65);
const ad = JSON.stringify({ op: 'advertise', channels: [{ id, topic: '/example', encoding: 'cdr', schemaName: 'std_msgs/msg/String' }] });

function fixture(protocol = 'foxglove.sdk.v1') {
  let t = 1000;
  const writes = [], timers = new Map();
  const socket = {
    protocol, readyState: 0, bufferedAmount: 0,
    send(frame) { writes.push(frame); },
    close() { this.readyState = 3; this.onclose(new Event('close')); },
  };
  const ws = new FoxgloveWss('wss://test.example/', {
    openSocket(url, offered) { assert.equal(offered, 'foxglove.sdk.v1'); return socket; },
    now: () => t,
    schedule(fn, ms) { assert.equal(ms, 500); timers.set(fn, ms); return fn; },
    cancel(fn) { timers.delete(fn); },
  });
  return {
    socket, ws, writes, timers,
    open() { socket.readyState = 1; socket.onopen(); },
    time(n) { t = n; },
    reply(obj) { socket.onmessage({ data: JSON.stringify(obj) }); },
    capability() { this.reply({ op: 'command_freshness', commandSession: session }); },
    ack() { this.reply({ op: 'command_advertised', channelIds: [id] }); },
    activate() {
      this.open(); this.capability(); ws.send(ad); this.ack();
      this.time(1002); this.reply({ op: 'clock', id: 1, clock_ms: 10001 });
    },
    tick() { const fn = timers.keys().next().value; assert(fn); timers.delete(fn); fn(); },
  };
}

test('negotiates SDK v1 on WSS, sends opt-in before open and preserves Foxglove subscriptions', () => {
  assert.throws(() => new FoxgloveWss('ws://test/'), /WSS/);
  const bad = fixture('foxglove.websocket.v1');
  bad.open();
  assert.equal(bad.socket.readyState, 3);
  assert.deepEqual(bad.writes, []);
  const f = fixture();
  const subscribe = '{"op":"subscribe","subscriptions":[{"id":1,"channelId":2}]}';
  f.ws.onopen = () => f.ws.send(subscribe);
  f.open();
  assert.deepEqual(f.writes, ['{"op":"command_freshness"}', subscribe]);
  const video = Uint8Array.of(1, 0, 1, 25, 6).buffer;
  const reads = [];
  f.ws.onmessage = event => reads.push(event.data);
  f.socket.onmessage({ data: video });
  f.reply({ op: 'advertise', channels: [] });
  assert.strictEqual(reads[0], video);
  assert.deepEqual(JSON.parse(reads[1]), { op: 'advertise', channels: [] });
  f.ws.send(command); // Untracked ordinary Foxglove channel.
  assert.deepEqual(f.writes.at(-1), command);
  assert.throws(() => f.ws.send(Uint8Array.of(0x43, 5)), /sendCommand/);
  f.ws.send(Uint8Array.of(2, 77));
  assert.deepEqual(f.writes.at(-1), Uint8Array.of(2, 77));
  assert.equal(f.ws.commandSession, undefined);
  assert.equal(f.ws.sendCommand(command, 1000), false);
});

test('requires explicit channel ACK and clock, writes the bound v5 envelope and unmodified client message', () => {
  const f = fixture();
  f.open(); f.capability(); f.ack();
  assert.equal(f.ws.isAdvertised(id), false);
  f.ws.send(ad);
  assert.equal(f.ws.sendCommand(command, 1000), false);
  f.ack();
  f.time(1001);
  assert.equal(f.ws.sendCommand(command, 1001), false);
  f.time(1002);
  f.reply({ op: 'clock', id: 1, clock_ms: 10001 });
  const sliced = Uint8Array.from([0, ...command, 0]).subarray(1, 1 + command.length);
  assert(f.ws.sendCommand(sliced, 1002));
  const frame = f.writes.at(-1), v = new DataView(frame.buffer);
  assert.deepEqual([...frame.slice(0, 2)], [0x43, 5]);
  assert.equal(v.getBigUint64(2), BigInt(session));
  assert.equal(v.getUint32(10), 1);
  assert.equal(v.getBigUint64(14), 10099n);
  assert.deepEqual(frame.slice(22), command);
  f.ws.send(JSON.stringify({ op: 'unadvertise', channelIds: [id] }));
  f.ack();
  f.time(1003);
  assert.equal(f.ws.sendCommand(command, 1003), false);
  assert.equal(f.ws.lastSequence, 1);
});

test('backpressure drops inputs and probes, permits only a newly sampled input after drain', () => {
  const f = fixture();
  f.activate();
  const n = f.writes.length;
  f.socket.bufferedAmount = 1;
  assert.equal(f.ws.sendCommand(command, 1002), false);
  f.tick();
  assert.equal(f.writes.length, n);
  f.socket.bufferedAmount = 0;
  f.time(1003);
  assert.equal(f.ws.sendCommand(command, 1002), false);
  assert.equal(f.ws.sendCommand(command, 1004), false);
  assert.equal(f.ws.sendCommand(command, 1003), true);
  assert.equal(f.ws.lastSequence, 1);
  f.ws.close();
  assert.equal(f.timers.size, 0);
});

test('clock holdover handles a ten-second outage and expires after fifteen seconds', () => {
  const f = fixture();
  f.activate();
  f.time(11002);
  assert.equal(f.ws.sendCommand(command, 10902), false);
  assert(f.ws.sendCommand(command, 11002));
  f.time(16003);
  assert.equal(f.ws.sendCommand(command, 16003), false);
  f.tick();
  f.time(16005);
  f.reply({ op: 'clock', id: 2, clock_ms: 25004 });
  assert(f.ws.sendCommand(command, 16005));
});

test('contradictory clocks fail closed until a valid fresh observation', () => {
  const f = fixture();
  f.activate();
  f.time(1500); f.tick(); f.time(1502);
  f.reply({ op: 'clock', id: 2, clock_ms: 50000 });
  assert.equal(f.ws.sendCommand(command, 1502), false);
  f.time(2000); f.tick(); f.time(2002);
  f.reply({ op: 'clock', id: 3, clock_ms: 11001 });
  assert(f.ws.sendCommand(command, 2002));
});

test('rejects malformed session IDs, repeated capabilities and oversized command packets', () => {
  for (const commandSession of [42, '-1', '18446744073709551616']) {
    const f = fixture();
    f.open(); f.reply({ op: 'command_freshness', commandSession });
    assert.equal(f.socket.readyState, 3);
  }
  const f = fixture();
  f.activate();
  const max = new Uint8Array(490); max.set(command);
  assert(f.ws.sendCommand(max, 1002));
  assert.equal(f.writes.at(-1).length, 512);
  const large = new Uint8Array(491); large.set(command);
  f.time(1003);
  assert.equal(f.ws.sendCommand(large, 1003), false);
  f.capability();
  assert.equal(f.socket.readyState, 3);
  assert.equal(f.ws.commandSession, undefined);
});

test('applies each acknowledged deadline to its own wire expiry and stale-input check', () => {
  const f = fixture();
  f.open(); f.capability();
  const ids = [1, 2];
  f.ws.send(JSON.stringify({ op: 'advertise', channels: ids.map(id => ({ id })) }));
  f.reply({ op: 'command_advertised', channelIds: ids, deadlinesMs: { 1: 250, 2: 60 } });
  f.time(1002); f.reply({ op: 'clock', id: 1, clock_ms: 10001 });
  const makeCommand = id => {
    const data = command.slice();
    new DataView(data.buffer).setUint32(1, id, true);
    return data;
  };
  for (const [id, sample, expiry] of [[1, 1002, 10249n], [2, 1003, 10060n]]) {
    f.time(sample);
    assert(f.ws.sendCommand(makeCommand(id), sample));
    assert.equal(new DataView(f.writes.at(-1).buffer).getBigUint64(14), expiry);
  }
  f.time(1200);
  assert.equal(f.ws.sendCommand(makeCommand(2), 1100), false);
  assert.equal(f.ws.sendCommand(makeCommand(1), 1101), true);
  f.ws.close();
});

test('malformed or missing channel limits never activate that channel through the legacy default', () => {
  const f = fixture();
  f.open(); f.capability();
  const ids = [1, 2, 3, 4, 5, 6, 7, 8, 9];
  f.ws.send(JSON.stringify({ op: 'advertise', channels: ids.map(id => ({ id })) }));
  const op = 'command_advertised';
  const deadlinesMs = { 1: 1, 2: 4294967295, 3: 0, 4: 1.5, 5: '60', 6: 4294967296 };
  f.reply({ op, channelIds: ids.slice(0, 7), deadlinesMs });
  f.reply({ op, channelIds: [8], deadlinesMs: null });
  f.reply({ op, channelIds: [9], deadlinesMs: [60] });
  f.reply({ op, channelIds: ids });
  assert.deepEqual(ids.filter(id => f.ws.isAdvertised(id)), [1, 2]);
  f.ws.close();
});

test('unlimited publication accepts a null per-channel limit without clock calibration', () => {
  const f = fixture();
  f.open(); f.capability(); f.ws.send(ad);
  assert.throws(() => f.ws.send(command), /sendCommand/);
  f.reply({ op: 'command_advertised', channelIds: [id], deadlinesMs: { [id]: null } });
  assert(f.ws.isAdvertised(id));
  f.time(20000);
  assert(f.ws.sendCommand(command, 1001));
  const frame = f.writes.at(-1), header = new DataView(frame.buffer);
  assert.equal(header.getBigUint64(2), BigInt(session));
  assert.equal(header.getUint32(10), 1);
  assert.equal(header.getBigUint64(14), 0n);
  assert.deepEqual(frame.slice(22), command);
  assert.equal(f.ws.sendCommand(command, 1001), false);
  f.socket.bufferedAmount = 1;
  assert.equal(f.ws.sendCommand(command, 20000), false);
  assert.equal(f.ws.lastSequence, 1);
  f.ws.send(command);
  assert.deepEqual(f.writes.at(-1), command);
  f.ws.send(JSON.stringify({ op: 'unadvertise', channelIds: [id] }));
  assert.throws(() => f.ws.send(command), /sendCommand/);
  f.ws.close();
});

test('ordinary publication cannot bypass an acknowledged or malformed bound', () => {
  for (const deadlinesMs of [{ [id]: 100 }, { [id]: 0 }, {}, null]) {
    const f = fixture();
    f.open(); f.capability(); f.ws.send(ad);
    f.reply({ op: 'command_advertised', channelIds: [id], deadlinesMs });
    assert.throws(() => f.ws.send(command), /sendCommand/);
    f.ws.close();
  }
});
