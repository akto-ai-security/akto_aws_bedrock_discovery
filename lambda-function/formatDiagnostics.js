/**
 * Best-effort diagnostics for the Unified S3 path. Use a closed vocabulary.
 * No samples, object keys, identity, request values or URLs leave in the body.
 */
const config = require('./config');

const MAX_GROUPS = 12;
const TIMEOUT_MS = 1500;
const operations = new Set(['InvokeModel', 'InvokeModelWithResponseStream', 'Converse', 'ConverseStream',
    'ChatCompletions', 'Responses']);
const families = ['claude', 'openai', 'nova', 'llama', 'mistral', 'deepseek', 'qwen', 'cohere'];

function shapeOf(body) {
    if (Array.isArray(body)) return 'events';
    if (Array.isArray(body.choices)) return 'choices';
    if (Array.isArray(body.output)) return 'outputItems';
    if (body.output?.message || body.content) return 'message';
    if (body.generation || body.completion || body.text || body.outputs || body.results) return 'generatedText';
    return 'other';
}

function classify(entry) {
    const input = entry.input?.inputBodyJson;
    const output = entry.output?.outputBodyJson;
    const model = typeof entry.modelId === 'string' ? entry.modelId.toLowerCase() : '';
    if (entry.operation === 'DISCOVERY' || entry.operation === 'TOOL_REQUEST') return null;
    if (!input || !output || typeof output !== 'object' || output.error || output.stopReason === 'guardrail_intervened'
        || /embed|rerank|image-gen|stable-diffusion/.test(model) || output.embedding || output.embeddings || output.images) return null;
    if (!(Array.isArray(input.messages) || Array.isArray(input.input) || typeof input.input === 'string'
        || typeof input.prompt === 'string' || typeof input.inputText === 'string' || typeof input.message === 'string')) return null;
    if (Array.isArray(output) && (!output.length || output.some(e => e?.error || e?.type === 'error'
        || e?.modelStreamErrorException))) return null;
    return {
        operation: operations.has(entry.operation) ? entry.operation : 'other',
        family: families.find(family => model.includes(family)) || 'other',
        shape: shapeOf(output)
    };
}

// One accumulator per invocation, shared by both live S3 passes. Historical
// recovery, AgentCore, discovery and synthetic tools never enter this path.
function createFormatDiagnostics() {
    const groups = new Map();
    let overflow = 0;

    function record(entry) {
        const category = classify(entry);
        if (!category) return;
        const key = [category.operation, category.family, category.shape].join('/');
        const group = groups.get(key);
        if (group) group.count++;
        else if (groups.size < MAX_GROUPS) groups.set(key, { ...category, count: 1 });
        else overflow++;
    }

    async function report(timeLeft) {
        if (!groups.size) return;
        const payload = {
            schemaVersion: 1,
            version: /^v\d{1,3}\.\d{1,3}(?:\.\d{1,3})?$/.test(config.CODE_VERSION) ? config.CODE_VERSION : 'unknown',
            unsupported: [...groups.values()], overflow
        };
        if (!config.BEDROCK_FORMAT_DIAGNOSTICS) return { ...payload, delivery: 'disabled' };
        if (timeLeft() < config.TIME_SAFETY_MARGIN_MS + TIMEOUT_MS) return { ...payload, delivery: 'deferred' };
        try {
            const url = URL.parse(config.DATA_INGESTION_ENDPOINT);
            if (url?.protocol !== 'https:' || !url.pathname.endsWith('/api/ingestData') || url.username || url.password
                || url.search || url.hash) return { ...payload, delivery: 'invalidEndpoint' };
            url.pathname = url.pathname.replace(/ingestData$/, 'bedrock/diagnostics');
            const result = await fetch(url.href, {
                method: 'POST', redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS),
                headers: { 'Content-Type': 'application/json', authorization: config.AKTO_API_KEY },
                body: JSON.stringify(payload)
            });
            await result.body?.cancel();
            return { ...payload, delivery: result.ok ? 'accepted' : 'rejected' };
        } catch {
            // Never fail ingestion, retry a batch or change the checkpoint for a notification.
            return { ...payload, delivery: 'failed' };
        }
    }
    return { record, report };
}

module.exports = { createFormatDiagnostics };
