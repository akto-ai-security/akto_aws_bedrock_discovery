/**
 * One-off v4.6 -> v4.7 backfill. This runs under the processor's existing run
 * lock. Only the release artifact prepared for this incident contains a target.
 * A scheduled invocation cannot choose the account, bucket or replay window.
 */
const { GetObjectCommand, PutObjectCommand } = require('@aws-sdk/client-s3');
const config = require('./config');
const { scopeId } = require('./recoveryScope');
const { getManifest } = require('./manifest');
const { openLogFileCursor, processLogFile, getLogStats, resetLogStats } = require('./s3Logs');
const { sendToDataIngestionService } = require('./aktoClient');

const windowMs = 72 * 60 * 60 * 1000;
const source = scopeId(config.AWS_ACCOUNT_ID, config.AWS_REGION, config.LOGS_BUCKET_NAME);
const marker = { Bucket: config.MARKERS_BUCKET_NAME,
    Key: config.MARKERS_PREFIX + 'bedrock-logs/recovery/v4.7-' + source + '.json' };

async function save(state) {
    await config.s3Client.send(new PutObjectCommand({
        ...marker, Body: JSON.stringify(state), ContentType: 'application/json'
    }));
}

// Snapshot the old high-water mark BEFORE normal processing moves it. A file at
// the same timestamp but absent from its key set belongs to the live scan.
async function prepareRecovery() {
    if (config.CODE_VERSION !== 'v4.7' || config.RECOVERY_TARGET !== source) return null;
    try {
        const { Body } = await config.s3Client.send(new GetObjectCommand(marker));
        const chunks = [];
        for await (const chunk of Body) chunks.push(chunk);
        const state = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (state.done) return null;
        if (state.source !== source || !Number.isFinite(state.start) || !Number.isFinite(state.end)
            || state.end <= state.start || state.end - state.start > windowMs) throw new Error('Invalid recovery marker');
        return state;
    } catch (error) {
        if (error.name !== 'NoSuchKey') throw error;
    }
    const prior = await getManifest();
    const now = Date.now();
    const end = Math.min(now, Date.parse(prior.lastProcessedTimestamp));
    if (prior.codeVersion !== 'v4.6' || !Number.isFinite(end) || end <= now - windowMs) return null;
    const state = {
        source, start: now - windowMs, end, endKeys: prior.processedKeysAtCheckpoint,
        files: 0, sent: 0, unreadable: 0, quarantined: 0, recent: [], attempts: 0, done: false
    };
    await save(state);
    return state;
}

function eligible(file, state) {
    const t = new Date(file.LastModified).getTime();
    if (t < state.start || t > state.end) return false;
    if (t === state.end && Array.isArray(state.endKeys) && !state.endKeys.includes(file.Key)) return false;
    return !state.last || t > state.last.time || (t === state.last.time && file.Key > state.last.key);
}

const operations = new Set(['InvokeModelWithResponseStream', 'InvokeModel', 'ConverseStream']);

// v4.6 only read output.message. Restrict the replay to the formats for which
// it could never have emitted a conversation. Do not replay discovery or
// previously supported assembled messages, even if their operation says stream.
const newFormat = body => Array.isArray(body) || (body.role === 'assistant' && !body.output?.message);

async function runRecovery(state, timeLeft, sendTimeLeft) {
    const summary = { files: 0, sent: 0 };
    const enoughTime = () => timeLeft() > config.TIME_SAFETY_MARGIN_MS;
    if (!enoughTime()) return { ...summary, status: 'deferred' };
    resetLogStats();
    const cursor = await openLogFileCursor(null, timeLeft, state.last?.time ?? state.start);
    const recent = new Set(state.recent);
    let batch;
    scan: while ((batch = await cursor.next()) !== null) {
        for (const file of batch) {
            if (!eligible(file, state)) continue;
            if (!enoughTime()) break scan;
            const filter = {
                unreadable: 0, newFormat,
                accept: entry => entry?.accountId === config.AWS_ACCOUNT_ID && entry.region === config.AWS_REGION
                    && operations.has(entry.operation) && typeof entry.requestId === 'string' && !!entry.requestId
                    && !recent.has(entry.requestId)
            };
            let messages = [];
            try {
                messages = await processLogFile(config.LOGS_BUCKET_NAME, file.Key, null, filter);
            } catch {
                filter.unreadable++;
            }
            // Briefly defer the whole file before sending anything from it. A
            // permanently missing side object must not stall the rest forever.
            if (filter.unreadable && ++state.attempts < 3) {
                await save(state);
                return { ...summary, status: 'retry', traffic: getLogStats() };
            }
            const unique = messages.filter(message => {
                const id = JSON.parse(message.requestHeaders)['X-Request-Id'];
                if (!id || recent.has(id)) return false;
                recent.add(id);
                return true;
            });
            if (unique.length) {
                const { sent, quarantined } = await sendToDataIngestionService(unique, sendTimeLeft);
                summary.sent += sent;
                state.sent += sent;
                state.quarantined += quarantined.length;
                // Keep marker size bounded even for a high-volume source. The
                // durable file cursor handles resumed runs and equal timestamps.
                state.recent = Array.from(recent).slice(-512);
                if (recent.size > 1024) {
                    recent.clear();
                    for (const id of state.recent) recent.add(id);
                }
            }
            state.last = { time: new Date(file.LastModified).getTime(), key: file.Key };
            state.attempts = 0;
            state.unreadable += filter.unreadable;
            state.files++;
            summary.files++;
            if (unique.length || summary.files % 50 === 0) await save(state);
        }
    }
    // A full-list cursor may already be complete while its returned batch
    // still has work. Only exhaustion of the loop proves we reached the end.
    state.done = batch === null && cursor.complete;
    const errors = state.unreadable + state.quarantined;
    const status = state.done ? (errors ? 'completed_with_errors' : 'completed') : 'deferred';
    if (state.done) {
        delete state.endKeys;
        delete state.last;
        delete state.recent;
    }
    await save(state);
    return { ...summary, status, recoveredTotal: state.sent, unreadable: state.unreadable,
        quarantined: state.quarantined, traffic: getLogStats() };
}

module.exports = { prepareRecovery, runRecovery };
