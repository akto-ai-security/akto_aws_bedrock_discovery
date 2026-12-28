const { FilterLogEventsCommand } = require('@aws-sdk/client-cloudwatch-logs');
const { LookupEventsCommand } = require('@aws-sdk/client-cloudtrail');
const { AWS_ACCOUNT_ID, AWS_REGION, NHI_TRAIL_LOG_GROUP, trailClient, cloudWatchLogsClient } = require('./config');

const coreBase = `arn:aws:bedrock-agentcore:${AWS_REGION}:${AWS_ACCOUNT_ID}:`;
const secretBase = `arn:aws:secretsmanager:${AWS_REGION}:${AWS_ACCOUNT_ID}:secret:`;
const roleBase = `arn:aws:iam::${AWS_ACCOUNT_ID}:role/`;
const VAULT_EVENTS = ['GetResourceApiKey', 'GetResourceOauth2Token'];
const USE_EVENTS = ['GetSecretValue', ...VAULT_EVENTS];
const USE_WINDOW_MS = 7 * 86400000;
const PAGES = 5;
const { AWS_LAMBDA_FUNCTION_NAME } = process.env;
let nextHistoryLookup = 0;

async function lookupHistory(AttributeKey, AttributeValue, optional, label, request = {}) {
    const delay = Math.max(0, nextHistoryLookup - Date.now());
    nextHistoryLookup = Date.now() + delay + 510;
    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
    return optional(label, () => trailClient.send(new LookupEventsCommand({
        ...request, LookupAttributes: [{ AttributeKey, AttributeValue }], MaxResults: 50
    })));
}

function parseEvent(raw) {
    try {
        const detail = JSON.parse(raw);
        return detail.awsRegion === AWS_REGION && detail.recipientAccountId === AWS_ACCOUNT_ID ? detail : {};
    } catch {
        return {};
    }
}

function trailDetail(event) {
    const detail = parseEvent(event.CloudTrailEvent);
    return detail.errorCode ? {} : detail;
}

async function recentSessions(roleArn, optional) {
    const { Events = [] } = await lookupHistory('ResourceName', roleArn, optional, 'STS issuance');
    return Events.map(trailDetail)
        .filter(e => e.eventSource === 'sts.amazonaws.com' && e.eventName?.startsWith('AssumeRole') &&
            e.requestParameters?.roleArn === roleArn)
        .sort((a, b) => b.eventTime.localeCompare(a.eventTime))
        .slice(0, 3)
        .map(e => {
            const expiry = Date.parse(e.responseElements?.credentials?.expiration);
            return { keyIdSuffix: e.responseElements?.credentials?.accessKeyId?.slice(-4), issuedAt: e.eventTime,
                expiresAt: expiry ? new Date(expiry).toISOString() : undefined };
        });
}

function usesOf(detail) {
    const roleArn = detail.userIdentity?.sessionContext?.sessionIssuer?.arn;
    if (!roleArn?.startsWith(roleBase) || !USE_EVENTS.includes(detail.eventName)) return [];
    if (AWS_LAMBDA_FUNCTION_NAME && detail.userIdentity.arn?.endsWith(`/${AWS_LAMBDA_FUNCTION_NAME}`)) return [];
    const { secretId, resourceCredentialProviderName: provider } = detail.requestParameters || {};
    const targets = new Set((detail.resources || []).map(resource => resource.ARN));
    if (secretId) targets.add(secretId.startsWith('arn:') ? secretId : secretBase + secretId);
    if (provider) {
        const kind = detail.eventName === 'GetResourceApiKey' ? 'apikey' : 'oauth2';
        targets.add(`${coreBase}token-vault/default/${kind}credentialprovider/${provider}`);
    }
    return [...targets].filter(target => target?.startsWith(secretBase) || target?.startsWith(`${coreBase}token-vault/`))
        .map(target => ({ target, roleArn, event: detail.eventName, time: detail.eventTime,
            status: detail.errorCode ? 'Failed' : 'Succeeded', session: detail.userIdentity.accessKeyId?.slice(-4) }));
}

async function lookupUses(AttributeKey, AttributeValue, optional, pages) {
    const end = Date.now();
    const uses = [];
    let NextToken;
    for (let page = 0; page < pages; page++) {
        const result = await lookupHistory(AttributeKey, AttributeValue, optional, 'Credential use',
            { StartTime: new Date(end - USE_WINDOW_MS), EndTime: new Date(end), NextToken });
        for (const event of result.Events || []) uses.push(...usesOf(parseEvent(event.CloudTrailEvent)));
        NextToken = result.NextToken;
        if (!NextToken) break;
    }
    return uses;
}

const secretUses = (secretArn, optional) => lookupUses('ResourceName', secretArn, optional, 3);

async function vaultUses(optional) {
    const uses = [];
    for (const eventName of VAULT_EVENTS) uses.push(...await lookupUses('EventName', eventName, optional, PAGES));
    if (!NHI_TRAIL_LOG_GROUP) return uses;
    const end = Date.now();
    let nextToken;
    for (let page = 0; page < PAGES; page++) {
        const result = await optional('Trail log events', () => cloudWatchLogsClient.send(new FilterLogEventsCommand({
            logGroupName: NHI_TRAIL_LOG_GROUP, startTime: end - USE_WINDOW_MS, endTime: end, limit: 200, nextToken,
            filterPattern: `{ ${USE_EVENTS.map(name => `($.eventName = "${name}")`).join(' || ')} }`
        })));
        for (const event of result.events || []) uses.push(...usesOf(parseEvent(event.message)));
        nextToken = result.nextToken;
        if (!nextToken) break;
    }
    return uses;
}

function activityFor(row, uses) {
    const { secretArn } = row.metadata;
    const matches = row.identityType === 'IAM role' ? use => use.roleArn === row.source
        : use => use.target === row.source || (secretArn && (use.target === secretArn || secretArn.startsWith(`${use.target}-`)));
    const latest = new Map();
    for (const { target, roleArn, ...use } of uses.filter(matches).sort((a, b) => b.time.localeCompare(a.time))) {
        const resource = target.startsWith(secretBase)
            ? target.slice(secretBase.length).replace(/-[a-zA-Z0-9]{6}$/, '') : target.split('/').pop();
        const key = [use.event, resource, roleArn, use.status].join();
        if (!latest.has(key)) latest.set(key, { ...use, resource, role: roleArn.split('/').pop() });
    }
    return [...latest.values()].slice(0, 10);
}

module.exports = { lookupHistory, trailDetail, recentSessions, secretUses, vaultUses, activityFor };
