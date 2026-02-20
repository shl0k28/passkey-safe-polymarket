const crypto = require('crypto');

const toBase64Url = (value) => {
  const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
};

class ChallengeStore {
  constructor(config) {
    this.redisUrl = String(config.redisUrl || '').trim();
    this.prefix = String(config.prefix || 'passkey-demo').trim();

    this.redis = null;
    this.mode = 'memory';

    this.memoryChallenges = new Map();
    this.memoryLocks = new Map();
    this.redisErrorLogged = false;
  }

  keyForChallenge(challengeId) {
    return `${this.prefix}:challenge:${challengeId}`;
  }

  keyForLock(lockName) {
    return `${this.prefix}:lock:${lockName}`;
  }

  async init() {
    if (!this.redisUrl) {
      this.mode = 'memory';
      return;
    }

    try {
      // Lazy-load so local dev still works if dependency is missing.
      const Redis = require('ioredis');
      this.redis = new Redis(this.redisUrl, {
        maxRetriesPerRequest: 2,
        enableReadyCheck: true,
        lazyConnect: true,
        connectTimeout: 5000,
      });
      this.redis.on('error', (error) => {
        if (this.redisErrorLogged) return;
        this.redisErrorLogged = true;
        const message = error instanceof Error ? error.message : String(error);
        console.error(`[challenge-store] redis error: ${message}`);
      });
      await this.redis.connect();
      await this.redis.ping();
      this.mode = 'redis';
      console.log('[challenge-store] using redis');
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`[challenge-store] redis unavailable, falling back to memory: ${message}`);
      this.redis = null;
      this.mode = 'memory';
    }
  }

  async close() {
    if (this.redis) {
      try {
        await this.redis.quit();
      } catch {
        // ignore close errors
      }
    }
    this.redis = null;
  }

  cleanupExpiredMemoryChallenges() {
    const now = Date.now();
    for (const [challengeId, challenge] of this.memoryChallenges.entries()) {
      if (challenge.expiresAt <= now) {
        this.memoryChallenges.delete(challengeId);
      }
    }

    for (const [key, lock] of this.memoryLocks.entries()) {
      if (lock.expiresAt <= now) {
        this.memoryLocks.delete(key);
      }
    }
  }

  async create(type, data, ttlMs) {
    const challengeId = toBase64Url(crypto.randomBytes(16));
    const record = {
      type,
      ...data,
      expiresAt: Date.now() + ttlMs,
    };

    if (this.mode === 'redis' && this.redis) {
      await this.redis.set(this.keyForChallenge(challengeId), JSON.stringify(record), 'PX', ttlMs);
    } else {
      this.memoryChallenges.set(challengeId, record);
    }

    return challengeId;
  }

  async get(challengeId) {
    if (!challengeId) return null;

    if (this.mode === 'redis' && this.redis) {
      const raw = await this.redis.get(this.keyForChallenge(challengeId));
      if (!raw) return null;
      try {
        return JSON.parse(raw);
      } catch {
        return null;
      }
    }

    this.cleanupExpiredMemoryChallenges();
    return this.memoryChallenges.get(challengeId) || null;
  }

  async delete(challengeId) {
    if (!challengeId) return;

    if (this.mode === 'redis' && this.redis) {
      await this.redis.del(this.keyForChallenge(challengeId));
      return;
    }

    this.memoryChallenges.delete(challengeId);
  }

  async withLock(lockName, ttlMs, fn) {
    const token = toBase64Url(crypto.randomBytes(12));
    const key = this.keyForLock(lockName);

    if (this.mode === 'redis' && this.redis) {
      const acquired = await this.redis.set(key, token, 'PX', ttlMs, 'NX');
      if (acquired !== 'OK') {
        throw new Error(`lock busy: ${lockName}`);
      }

      try {
        return await fn();
      } finally {
        await this.redis.eval(
          "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
          1,
          key,
          token
        );
      }
    }

    this.cleanupExpiredMemoryChallenges();
    const existing = this.memoryLocks.get(key);
    if (existing && existing.expiresAt > Date.now()) {
      throw new Error(`lock busy: ${lockName}`);
    }

    this.memoryLocks.set(key, {
      token,
      expiresAt: Date.now() + ttlMs,
    });

    try {
      return await fn();
    } finally {
      const current = this.memoryLocks.get(key);
      if (current && current.token === token) {
        this.memoryLocks.delete(key);
      }
    }
  }
}

module.exports = {
  ChallengeStore,
};
