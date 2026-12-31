const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

let server, base;
before(() => new Promise((ready) => {
  server = createApp().listen(0, '127.0.0.1', () => {
    base = `http://127.0.0.1:${server.address().port}`;
    ready();
  });
}));
after(() => server?.close());

test('adds and lists a to-do', async () => {
  const added = await fetch(`${base}/todos`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: 'Write docs' }),
  });
  assert.equal(added.status, 201);
  const list = await (await fetch(`${base}/todos`)).json();
  assert.ok(list.some((t) => t.title === 'Write docs'));
});

test('deletes a to-do once', async () => {
  assert.equal((await fetch(`${base}/todos/1`, { method: 'DELETE' })).status, 204);
  assert.equal((await fetch(`${base}/todos/1`, { method: 'DELETE' })).status, 404);
});

test('unknown pages give a JSON 404', async () => {
  const res = await fetch(`${base}/nope`);
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: 'not found' });
});
