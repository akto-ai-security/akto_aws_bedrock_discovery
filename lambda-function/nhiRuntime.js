const { FilterLogEventsCommand } = require('@aws-sdk/client-cloudwatch-logs');
const { AWS_ACCOUNT_ID, AWS_REGION, NHI_TRAIL_LOG_GROUP, cloudWatchLogsClient } = require('./config');
const { lookupHistory } = require('./nhiMetadata');

const services = {
    'secretsmanager.amazonaws.com': ['secretsmanager', 'secret:'],
    's3.amazonaws.com': ['s3', ''],
    'dynamodb.amazonaws.com': ['dynamodb', 'table/'],
    'bedrock.amazonaws.com': ['bedrock', 'knowledge-base/'],
    'rds-data.amazonaws.com': ['rds', 'cluster:'],
    'lambda.amazonaws.com': ['lambda', 'function:']
};

function observe(index, sessions, callers, raw, start, end) {
    let e;
    try { e = JSON.parse(raw); } catch { return; }
    const caller = e?.userIdentity;
    const principal = caller?.sessionContext?.sessionIssuer?.arn;
    const time = Date.parse(e?.eventTime);
    if (caller?.accountId !== AWS_ACCOUNT_ID ||
        e.recipientAccountId !== AWS_ACCOUNT_ID || e.awsRegion !== AWS_REGION ||
        !(time >= start && time <= end) || !/^[A-Za-z][A-Za-z0-9]{1,79}$/.test(e.eventName || '')) return;
    if (caller.type === 'IAMUser' && e.eventCategory === 'Data' && !e.errorCode && !e.errorMessage &&
        caller.arn?.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':user/') && Array.isArray(e.resources)) {
        for (const { ARN } of e.resources) {
            if (typeof ARN !== 'string') continue;
            const region = AWS_REGION + ':' + AWS_ACCOUNT_ID + ':';
            let asset;
            if (e.eventSource === 'bedrock.amazonaws.com' && e.eventName === 'InvokeAgent' &&
                ARN.startsWith('arn:aws:bedrock:' + region + 'agent-alias/')) {
                asset = 'arn:aws:bedrock:' + region + 'agent/' + ARN.split('/')[1];
            } else if (e.eventSource === 'bedrock-agentcore.amazonaws.com' &&
                ['InvokeAgentRuntime', 'InvokeHarness'].includes(e.eventName) &&
                ARN.startsWith('arn:aws:bedrock-agentcore:' + region)) {
                asset = ARN.split('/runtime-endpoint/')[0];
            }
            if (!asset) continue;
            if (!callers.has(asset)) callers.set(asset, new Map());
            const users = callers.get(asset);
            if (!users.has(caller.arn)) users.set(caller.arn, new Map());
            const keys = users.get(caller.arn);
            const key = caller.accessKeyId || '';
            if (!keys.has(key) || keys.get(key).time < e.eventTime) keys.set(key, { time: e.eventTime, eventName: e.eventName });
        }
        return;
    }
    if (caller.type !== 'AssumedRole' || !principal?.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':role/')) return;
    const service = Object.hasOwn(services, e.eventSource) && services[e.eventSource];
    if (!service || (e.eventCategory !== 'Data' &&
        !(service[0] === 'secretsmanager' && e.eventName === 'GetSecretValue'))) return;
    const [name, prefix] = service;
    const status = e.errorCode || e.errorMessage ? 'Failed' : 'Observed';
    const accessKeyId = /^ASIA[A-Z0-9]{16}$/.test(caller.accessKeyId) ? caller.accessKeyId : undefined;
    const created = Date.parse(caller.sessionContext?.attributes?.creationDate);
    const records = index.get(principal) || new Map();
    const resources = Array.isArray(e.resources) ? e.resources.map(r => r?.ARN) : [];
    if (name === 'secretsmanager') resources.push(e.requestParameters?.secretId);
    for (const value of resources) {
        if (typeof value !== 'string') continue;
        const arn = name === 's3' ? value.split('/')[0] : value;
        if (name === 's3' ? !/^arn:aws:s3:::[a-z0-9.-]{3,63}$/.test(arn) :
            !arn.startsWith('arn:aws:' + name + ':' + AWS_REGION + ':' + AWS_ACCOUNT_ID + ':' + prefix)) continue;
        if (arn.length > 512 || !/^[\w.:+=,@/-]+$/.test(arn)) continue;
        const key = JSON.stringify([arn, e.eventName, status, accessKeyId]);
        if (!records.has(key) || Date.parse(records.get(key).time) < time) {
            const record = { evidence: 'CloudTrail', arn, eventName: e.eventName, status, time: new Date(time).toISOString() };
            if (created <= time) record.createdAt = new Date(created).toISOString();
            if (accessKeyId) {
                record.keyIdSuffix = accessKeyId.slice(-4);
                sessions.set(record, accessKeyId);
            }
            records.set(key, record);
        }
    }
    if (records.size) index.set(principal, records);
}

async function runtimeIndex(optional) {
    const end = Date.now();
    const start = end - 86400000;
    const index = new Map();
    const callers = new Map();
    const sessions = new WeakMap();
    const warnings = new Set();
    for (const logs of NHI_TRAIL_LOG_GROUP ? [false, true] : [false]) {
        let token;
        const label = logs ? 'CloudTrail data events' : 'CloudTrail secret reads';
        for (let i = 0; i < 5; i++) {
            const page = await optional(label, () => logs ?
                cloudWatchLogsClient.send(new FilterLogEventsCommand({
                    logGroupName: NHI_TRAIL_LOG_GROUP, startTime: start, endTime: end, limit: 200,
                    filterPattern: '{ $.eventCategory = "Data" }', nextToken: token
                })) : lookupHistory({ LookupAttributes: [{ AttributeKey: 'EventName', AttributeValue: 'GetSecretValue' }],
                    StartTime: new Date(start), EndTime: new Date(end), MaxResults: 50, NextToken: token }));
            const events = logs ? page.events : page.Events;
            if (!events) { warnings.add(label + ' unavailable'); break; }
            for (const event of events) observe(index, sessions, callers, logs ? event.message : event.CloudTrailEvent, start, end);
            token = logs ? page.nextToken : page.NextToken;
            if (!token) break;
            if (i === 4) warnings.add(label + ' truncated');
        }
    }
    const lookups = new Map();
    async function activity(role, optional, issues) {
        if (!role.startsWith('arn:aws:iam::' + AWS_ACCOUNT_ID + ':role/')) return [];
        const records = index.get(role) || new Map();
        if (records.size > 20) issues.add('Role activity truncated');
        const events = [...records.values()].sort((a,b) => b.time.localeCompare(a.time)).slice(0,20);
        const ids = new Map();
        for (const event of events) {
            const key = sessions.get(event);
            if (!key) continue;
            if (!ids.has(key)) ids.set(key, 'sts-' + ids.size);
            event.id = ids.get(key);
        }
        const since = new Date(end - 90 * 86400000);
        if (!lookups.has(role)) {
            lookups.set(role, optional('STS issuance', async () => {
                const page = await lookupHistory({
                    LookupAttributes: [{ AttributeKey: 'ResourceName', AttributeValue: role }],
                    StartTime: since, EndTime: new Date(end), MaxResults: 50
                });
                let latest;
                for (const item of page.Events || []) {
                    if (!['AssumeRole', 'AssumeRoleWithSAML', 'AssumeRoleWithWebIdentity'].includes(item.EventName)) continue;
                    let sts;
                    try { sts = JSON.parse(item.CloudTrailEvent); } catch { continue; }
                    const created = Date.parse(sts?.eventTime);
                    if (sts?.eventSource !== 'sts.amazonaws.com' || sts.eventName !== item.EventName ||
                        sts.errorCode || sts.errorMessage || sts.recipientAccountId !== AWS_ACCOUNT_ID ||
                        sts.requestParameters?.roleArn !== role || !(created >= since.getTime() && created <= end)) continue;
                    const issued = sts.responseElements?.credentials;
                    if (!/^ASIA[A-Z0-9]{16}$/.test(issued?.accessKeyId)) continue;
                    const expiry = Date.parse(issued.expiration);
                    const credentialExpiry = expiry > created ? new Date(expiry).toISOString() : undefined;
                    if (ids.has(issued.accessKeyId)) {
                        for (const event of events) {
                            if (sessions.get(event) === issued.accessKeyId && credentialExpiry) event.credentialExpiry = credentialExpiry;
                        }
                    }
                    if (!latest || created > Date.parse(latest.createdAt)) {
                        latest = { evidence: 'STS issuance', id: ids.get(issued.accessKeyId) || 'sts-' + ids.size,
                            keyIdSuffix: issued.accessKeyId.slice(-4), createdAt: new Date(created).toISOString(), credentialExpiry };
                    }
                }
                return { latest, status: page.NextToken ? 'Partial' : 'Checked' };
            }));
        }
        const { latest, status } = await lookups.get(role);
        if (status === 'Partial') issues.add('Partial STS issuance history');
        const history = { evidence: 'STS history', createdAt: since.toISOString(), time: new Date(end).toISOString(),
            status: status || 'Unavailable' };
        return latest ? [...events, latest, history] : [...events, history];
    }
    return { activity, warnings, callers };
}

module.exports = { runtimeIndex };
