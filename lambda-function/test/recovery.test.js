const assert = require('node:assert/strict');
const { load, logEntry, quiet, invoke, awsError } = require('./harness');
const { acheck, done } = require('./assert-lite');
const { scopeId } = require('../recoveryScope');

const hour = 3600_000;
const cut = new Date(Date.now() - 3600_000).toISOString();
const target = scopeId('1', 'us-east-1', 'b');
const file = (name, hours) => ({ Key: 'p/' + name + '.gz', Size: 3,
    LastModified: hours === 1 ? cut : new Date(Date.now() - hours * hour).toISOString() });
const initial = () => ({
    recoveryTarget: target,
    manifest: JSON.stringify({ codeVersion: 'v4.6', lastProcessedTimestamp: cut,
        processedKeysAtCheckpoint: ['p/boundary.gz'] }),
    files: [file('old', 50)], logGroups: [],
    entriesFor: key => [native(key)]
});
function native(requestId) {
    return logEntry({ requestId, operation: 'InvokeModel', output: {
        outputBodyJson: { role: 'assistant', content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn' }
    } });
}
const stream = () => [
    { type: 'message_start', message: { role: 'assistant' } },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'done' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'message_delta', delta: { stop_reason: 'end_turn' } },
    { type: 'message_stop' }
];
async function run(state) {
    const restore = quiet();
    try {
        const { handler } = load(state);
        const post = global.fetch;
        const ids = [];
        let discoveries = 0;
        global.fetch = async (url, options) => {
            for (const m of JSON.parse(options.body).batchData) {
                const headers = JSON.parse(m.requestHeaders);
                if (headers['bedrock-operation'] === 'DISCOVERY') discoveries++;
                else ids.push(headers['X-Request-Id']);
            }
            return post(url, options);
        };
        const response = await invoke(handler);
        assert.equal(response.statusCode, 200);
        return { ...JSON.parse(response.body), ids, discoveries };
    } finally { restore(); }
}

(async () => {
    for (const wrong of [null, scopeId('2', 'us-east-1', 'b'), scopeId('1', 'us-west-2', 'b'), scopeId('1', 'us-east-1', 'other')]) {
        await acheck('disabled or mismatched scope leaves history and markers alone', async () => {
            const state = { ...initial(), recoveryTarget: wrong };
            const result = await run(state);
            assert.equal(result.recovery, undefined);
            assert.deepEqual(result.ids, []);
            assert.equal(state.recovery, undefined);
        });
    }
    await acheck('recovers only eligible v4.6 misses once, preserving live work and timestamp ties', async () => {
        const state = initial();
        state.files.push(file('too-old', 73), file('boundary', 1), file('new-tie', 1), file('live', 0.25));
        const first = await run(state);
        assert.deepEqual(first.ids, ['p/new-tie.gz', 'p/live.gz', 'p/old.gz', 'p/boundary.gz']);
        assert.equal(first.recovery.sent, 2);
        assert.equal(first.recovery.status, 'completed');
        assert.equal(first.discoveries, 1);
        assert.equal(JSON.parse(state.manifest).lastProcessedTimestamp, state.files.at(-1).LastModified);
        const marker = state.recovery;
        assert.equal(JSON.parse(marker).done, true);
        assert.equal((await run(state)).ids.length, 0);
        assert.equal(state.recovery, marker);
    });
    await acheck('a stored tool request recovers once without its input, discovery or a final answer', async () => {
        const state = initial();
        const events = stream();
        events[1].content_block = { type: 'tool_use', name: 'Bash', id: 't1', input: {} };
        events[2].delta = { type: 'input_json_delta', partial_json: '{}' };
        events[4].delta.stop_reason = 'tool_use';
        const e = logEntry({ operation: 'InvokeModelWithResponseStream', requestId: 'original',
            output: { outputBodyJson: events } });
        e.input = {};
        state.files.push(file('copy', 36));
        state.entriesFor = () => [e, { ...e, accountId: 'other', requestId: 'foreign' }];
        const first = await run(state);
        assert.deepEqual(first.ids, ['original:tool:t1']);
        assert.equal(first.discoveries, 0);
        assert.equal(first.recovery.status, 'completed');
        assert.equal(first.recovery.unreadable, 0);
        assert.equal(first.recovery.sent, 1);
        assert.deepEqual((await run(state)).ids, []);
    });
    await acheck('no replay for fresh install or v4.7 manifest without original boundary', async () => {
        const state = initial();
        state.manifest = JSON.stringify({ lastProcessedTimestamp: cut, codeVersion: 'v4.7' });
        assert.equal((await run(state)).recovery, undefined);
        state.manifest = null;
        assert.equal((await run(state)).recovery, undefined);
        assert.equal(state.recovery, undefined);
    });
    await acheck('no repeat discovery, assembled responses, foreign logs or duplicate requests', async () => {
        const state = initial();
        const entry = logEntry({ requestId: 'stream', operation: 'InvokeModelWithResponseStream',
            output: { outputBodyJson: stream() } });
        state.entriesFor = () => [entry, entry, { ...entry, requestId: 'foreign', accountId: '2' },
            { ...entry, requestId: 'region', region: 'west' }, { ...entry, requestId: '' },
            logEntry({ operation: 'ConverseStream' }), logEntry(), native('native')];
        const result = await run(state);
        assert.deepEqual(result.ids, ['stream', 'native']);
        assert.equal(result.discoveries, 0);
        assert.equal(JSON.parse(state.manifest).lastProcessedTimestamp, cut);
        assert.ok(!state.recovery.includes('question'));
    });
    await acheck('body failure retries from its own marker and only sends when available', async () => {
        const state = initial();
        state.entriesFor = () => [{ ...native('detached'), input: { inputBodyS3Path: 's3://b/p/data/req' } }];
        state.rawBodyFor = key => { if (key.includes('/data/')) throw awsError('AccessDenied'); };
        assert.equal((await run(state)).recovery.status, 'retry');
        assert.equal(JSON.parse(state.recovery).done, false);
        state.rawBodyFor = key => key.includes('/data/') && Buffer.from('{"messages":[{"role":"user","content":"test"}]}');
        assert.deepEqual((await run(state)).ids, ['detached']);
        assert.equal(JSON.parse(state.recovery).done, true);
        assert.equal(JSON.parse(state.manifest).lastProcessedTimestamp, cut);
    });
    await acheck('a failed file cannot repeat an accepted file or stall the whole window', async () => {
        const state = initial();
        state.files.push(file('corrupt', 30), file('good', 5));
        state.rawBodyFor = key => key.includes('corrupt') && Buffer.from('bad');
        assert.deepEqual((await run(state)).ids, ['p/old.gz']);
        assert.deepEqual((await run(state)).ids, []);
        const last = await run(state);
        assert.equal(last.recovery.status, 'completed_with_errors');
        assert.equal(last.recovery.unreadable, 1);
        assert.deepEqual(last.ids, ['p/good.gz']);
        assert.equal(last.recovery.recoveredTotal, 2);
    });
    await acheck('a denied marker read blocks recovery and allows live processing', async () => {
        const state = initial();
        state.markerError = 'AccessDenied';
        state.files.push(file('live', 0.2));
        const result = await run(state);
        assert.deepEqual(result.ids, ['p/live.gz']);
        assert.equal(result.recovery.status, 'marker_error');
        assert.equal(state.recovery, undefined);
    });
    await acheck('a low budget resumes from the frozen boundary after live processing advances', async () => {
        const state = initial();
        const restore = quiet();
        try {
            const { modules } = load(state);
            const { prepareRecovery, runRecovery } = modules('recovery.js');
            const frozen = await prepareRecovery();
            assert.equal((await runRecovery(frozen, () => 0)).status, 'deferred');
            state.manifest = JSON.stringify({ codeVersion: 'v4.7', lastProcessedTimestamp: new Date().toISOString() });
            const saved = await prepareRecovery();
            assert.equal(saved.end, Date.parse(cut));
            assert.equal(saved.start, frozen.start);
        } finally { restore(); }
        assert.deepEqual((await run(state)).ids, ['p/old.gz']);
    });
    await acheck('marker corruption fails closed', async () => {
        const state = initial();
        state.recovery = 'not JSON';
        const result = await run(state);
        assert.equal(result.recovery.status, 'marker_error');
        assert.deepEqual(result.ids, []);
        assert.equal(state.recovery, 'not JSON');
    });
    done();
})();
