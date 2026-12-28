const { createHash } = require('node:crypto');

// A release may opt in one source account, source region and log bucket. The
// artifact contains no log content, object paths or plaintext client identifiers.
function scopeId(account, region, bucket) {
    return createHash('sha256').update(JSON.stringify([account, region, bucket])).digest('hex');
}

module.exports = { scopeId };
