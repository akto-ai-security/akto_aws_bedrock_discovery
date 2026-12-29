const { test } = require('node:test');
const assert = require('node:assert/strict');
const { load, logEntry, mkFiles, quiet, invoke } = require('./harness');

const enabled = { BEDROCK_FORMAT_DIAGNOSTICS: 'true' };
const unsupported = (i = 0) => logEntry({
    i, modelId: 'global.anthropic.claude-PRIVATE', operation: 'InvokeModelWithResponseStream',
    question: 'PRIVATE', output: { outputBodyJson: [{ PRIVATE: 'PRIVATE' }] }
});

// Capture traffic at the HTTP boundary, including attempts to use any other URL.
async function run(entries, env = enabled, send = () => ({ ok: true })) {
    const restore = quiet();
    const original = global.fetch;
    try {
        const state = { files: mkFiles(1), logGroups: [], entriesFor: () => entries };
        const { handler } = load(state, env);
        const post = global.fetch;
        const notifications = [], messages = [];
        global.fetch = async (url, options) => {
            if (url.endsWith('/api/ingestData')) {
                messages.push(...JSON.parse(options.body).batchData);
                return post(url, options);
            }
            notifications.push({ url, options });
            return send(options);
        };
        const result = await invoke(handler);
        assert.equal(result.statusCode, 200);
        assert.equal(JSON.parse(state.manifest).lastProcessedTimestamp, state.files[0].LastModified.toISOString());
        const count = messages.length;
        const replay = await invoke(handler);
        assert.equal(replay.statusCode, 200);
        assert.equal(messages.length, count);
        assert.equal(JSON.parse(replay.body).formatDiagnostics, undefined);
        return { summary: JSON.parse(result.body), notifications, messages };
    } finally {
        global.fetch = original;
        restore();
    }
}

test('default is local counters only, with no diagnostics POST', async () => {
    const { summary, notifications } = await run([unsupported()], {});
    assert.equal(summary.formatDiagnostics.delivery, 'disabled');
    assert.equal(summary.s3.traffic.unsupportedFormats, 1);
    assert.equal(notifications.length, 0);
});

test('no extracted conversation still produces one strictly bounded, sanitized diagnostic', async () => {
    const { summary, notifications, messages } = await run([unsupported(), unsupported(1)]);
    assert.equal(summary.formatDiagnostics.delivery, 'accepted');
    assert.equal(summary.messagesSent, messages.length);
    assert.equal(summary.s3.traffic.conversationsExtracted, 0);
    assert.equal(notifications.length, 1);
    const [{ url, options }] = notifications;
    assert.equal(url, 'https://stub.akto.io/api/bedrock/diagnostics');
    assert.equal(options.headers.authorization, 'k');
    assert.equal(options.redirect, 'error');
    assert.equal(options.method, 'POST');
    const payload = JSON.parse(options.body);
    assert.deepEqual(payload, { schemaVersion: 1, version: summary.codeVersion,
        unsupported: [{ operation: 'InvokeModelWithResponseStream', family: 'claude', shape: 'events', count: 2 }], overflow: 0 });
    assert.doesNotMatch(options.body, /PRIVATE|assumed-role|app-role|session|requestId|bucket/i);
});

test('failure or rejection cannot change regular delivery or trigger reprocessing', async () => {
    for (const [expected, send] of [
        ['rejected', () => ({ ok: false, status: 404 })],
        ['failed', () => { throw Error('PRIVATE'); }],
        ['failed', ({ signal }) => new Promise((resolve, reject) => {
            const timer = setTimeout(resolve, 3000);
            signal.addEventListener('abort', () => { clearTimeout(timer); reject(signal.reason); }, { once: true });
        })]
    ]) {
        const { summary, notifications, messages } = await run([logEntry(), unsupported(1)], enabled, send);
        assert.equal(summary.formatDiagnostics.delivery, expected);
        assert.equal(notifications.length, 1);
        assert.equal(summary.s3.traffic.conversationsExtracted, 1);
        assert.equal(messages.filter(m => JSON.parse(m.requestHeaders)['bedrock-operation'] === 'Converse').length, 1);
        assert.doesNotMatch(JSON.stringify(summary), /PRIVATE/);
    }
});

test('opt-outs, unattributed traffic, blocked outputs, non-chat, missing input and tool steps stay quiet', async () => {
    const { notifications, summary } = await run([
        { ...unsupported(), identity: {} },
        { ...unsupported(), operation: 'DISCOVERY' },
        { ...unsupported(), operation: 'TOOL_REQUEST' },
        { ...unsupported(), input: {} },
        { ...unsupported(), modelId: 'amazon.titan-embed-text-v2:0' },
        logEntry({ output: { outputBodyJson: { stopReason: 'guardrail_intervened' } } }),
        logEntry({ output: { outputBodyJson: { role: 'assistant', stop_reason: 'tool_use',
            content: [{ type: 'tool_use', id: 'a', name: 'read' }] } } }),
        logEntry({ output: { outputBodyJson: [{ type: 'message_start', message: { role: 'assistant' } }] } }),
        logEntry({ output: { outputBodyJson: { choices: [{ message: { role: 'assistant' }, finish_reason: 'length' }] } } })
    ]);
    assert.equal(notifications.length, 0);
    assert.equal(summary.formatDiagnostics, undefined);
    assert.equal((await run([unsupported()], { ...enabled, INGEST_SERVICE_AGENT_TRAFFIC: 'false' })).notifications.length, 0);
});

test('only the canonical HTTPS ingestion origin is eligible, without redirects or query parameters', async () => {
    for (const endpoint of ['http://stub.akto.io/api/ingestData', 'https://stub.akto.io/other',
        'https://stub.akto.io/api/ingestData?query=PRIVATE', 'invalid']) {
        const { notifications, summary } = await run([unsupported()], { ...enabled, DATA_INGESTION_ENDPOINT: endpoint });
        assert.equal(notifications.length, 0);
        assert.equal(summary.formatDiagnostics.delivery, 'invalidEndpoint');
    }
});

test('group count is capped across passes and the deadline wins over notifications', async () => {
    const { modules } = load({}, enabled);
    const diagnostics = modules('formatDiagnostics').createFormatDiagnostics();
    for (const operation of ['Converse', 'InvokeModel', 'PRIVATE']) {
        for (const modelId of ['openai', 'claude', 'nova', 'llama', 'cohere', 'PRIVATE']) {
            diagnostics.record({ ...unsupported(), operation, modelId });
        }
    }
    const report = await diagnostics.report(() => 500);
    assert.equal(report.delivery, 'deferred');
    assert.equal(report.unsupported.length, 12);
    assert.equal(report.overflow, 6);
    assert.doesNotMatch(JSON.stringify(report), /PRIVATE/);
});
