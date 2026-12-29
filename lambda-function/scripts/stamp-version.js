/**
 * Writes the VERSION file that gets baked into the deployment zip.
 *
 * Run automatically by `npm run package` (npm invokes the "pre<script>" hook), so a build
 * can never be produced without one.
 *
 * There is deliberately NO fallback. This used to default to package.json's version, which
 * is never bumped — so forgetting the environment variable silently stamped v1.0.0 into a
 * zip uploaded to a folder named something else, and the mislabelled build then reported
 * the wrong version on every message it sent. A build is a release artifact; guessing its
 * name is worse than refusing to build.
 */
const fs = require('fs');
const path = require('path');

const version = (process.env.VERSION || '').trim();

if (!version) {
    console.error(`
  ✗ VERSION is not set, so this build has no name.

    Set it to the S3 folder you intend to publish into, so the version reported by the
    running code matches the folder it was fetched from:

        VERSION=v1.2 npm run package

    then upload to the matching folder:

        aws s3 cp ../akto-bedrock-processor.zip \\
          s3://lambda-code-akto-<region>/unified_bedrock/v1.2/akto-bedrock-processor.zip
`);
    process.exit(1);
}

// Reset on EVERY build. A normal release must never inherit an earlier opt-in.
const recoveryPath = path.join(__dirname, '..', 'RECOVERY.json');
fs.writeFileSync(recoveryPath, 'null\n');
if (process.env.BEDROCK_RECOVERY_SAMPLE) {
    if (version !== 'v4.7') throw new Error('Historical recovery is limited to v4.7');
    const { scopeId } = require('../recoveryScope');
    let record;
    try {
        record = JSON.parse(fs.readFileSync(process.env.BEDROCK_RECOVERY_SAMPLE, 'utf8'));
    } catch {
        throw new Error('Cannot read the local recovery scope sample');
    }
    const ref = record?.input?.inputBodyS3Path;
    const match = typeof ref === 'string' && ref.match(/^s3:\/\/([^/]+)\/(?:.*\/)?AWSLogs\/(\d{12})\/BedrockModelInvocationLogs\/([^/]+)\//);
    if (!match || match[2] !== record.accountId || match[3] !== record.region) {
        throw new Error('Recovery requires matching source account and region in the log and S3 reference');
    }
    fs.writeFileSync(recoveryPath, JSON.stringify({ target: scopeId(match[2], match[3], match[1]) }) + '\n');
    console.log('  enabled scoped v4.7 recovery for one source');
}

// Editing the VERSION file by hand does not work — this overwrites it on every build,
// which is the point: the stamp always comes from the command that produced the artifact.
fs.writeFileSync(path.join(__dirname, '..', 'VERSION'), version + '\n');
console.log(`  stamped VERSION = ${version}`);
