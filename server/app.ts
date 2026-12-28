import express, { type Request, type Response } from 'express';
import type { AgentStatus, TaskMode } from '../shared/types.ts';
import { generateAgentKeyPair, validateEd25519PublicKeyPem } from './crypto.ts';
import {
  RateLimiter,
  securityHeadersMiddleware,
  structuredRequestLogger,
} from './security.ts';
import { validateExternalWebhookUrl } from './trust.ts';
import { AegisStore, ExternalKeyCustodyError } from './store.ts';
import { executeResearchTask } from './runner.ts';
import {
  runBadWorkAttack,
  runImpersonationAttack,
  runSybilReviewAttack,
} from './attacks.ts';
import type { WebhookChallengeOptions } from './webhook.ts';

export interface CreateAppOptions {
  isProduction?: boolean;
  webhookOverrides?: Pick<WebhookChallengeOptions, 'resolveHost' | 'fetchImpl' | 'timeoutMs'>;
  enableRequestLogging?: boolean;
}

export function createApp(store: AegisStore, options: CreateAppOptions = {}) {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  const limiter = new RateLimiter();

  app.use(securityHeadersMiddleware(isProduction));
  if (options.enableRequestLogging !== false) {
    app.use(structuredRequestLogger);
  }
  app.use(express.json({ limit: '100kb' }));

  // Public auth status + first-run operator setup / login endpoints
  app.get('/api/auth/status', (req: Request, res: Response) => {
    res.json(store.auth.getStatus(req));
  });

  app.post('/api/auth/setup', limiter.middleware('auth', 10, 60_000), (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const passphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
    try {
      const session = store.auth.setupFirstOperator(passphrase);
      res.status(201).json(session);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to complete operator setup.';
      const status = message.includes('already') || message.includes('environment') ? 409 : 400;
      res.status(status).json({ error: message });
    }
  });

  app.post('/api/auth/login', limiter.middleware('auth', 12, 60_000), (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const passphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
    try {
      const session = store.auth.login(passphrase);
      res.json(session);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Sign-in failed.';
      res.status(401).json({ error: message });
    }
  });

  const requireOperator = store.auth.requireOperator;

  app.post(
    '/api/auth/change-passphrase',
    requireOperator,
    limiter.middleware('auth', 8, 60_000),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const currentPassphrase = typeof body.currentPassphrase === 'string' ? body.currentPassphrase : '';
      const newPassphrase = typeof body.newPassphrase === 'string' ? body.newPassphrase : '';
      try {
        const session = store.auth.changePassphrase(currentPassphrase, newPassphrase);
        store.appendAudit({
          category: 'governance',
          actorId: 'operator',
          actorName: 'Human Operator',
          summary: 'Rotated operator passphrase credential',
          severity: 'verified',
          details: { action: 'passphrase_rotation' },
        });
        res.json(session);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to update operator passphrase.';
        const status = message.includes('environment') ? 409 : message.includes('incorrect') ? 401 : 400;
        res.status(status).json({ error: message });
      }
    },
  );

  // Public SSE stream: minimal redacted summary only (never broadcasts audit/envelope metadata)
  app.get('/api/stream', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    store.addSseClient(res, 'public');
    res.write(`event: snapshot\ndata: ${JSON.stringify(store.getPublicSnapshot())}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(keepAlive);
      }
    }, 20_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      store.removeSseClient(res);
    });
  });

  // Authenticated Operator SSE stream: full live snapshot including audit entries & envelopes
  app.get('/api/stream/operator', requireOperator, (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    store.addSseClient(res, 'operator');
    res.write(`event: snapshot\ndata: ${JSON.stringify(store.getSnapshot())}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(keepAlive);
      }
    }, 20_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      store.removeSseClient(res);
    });
  });

  // Scoped state read: redacted summary for unauthenticated callers, full snapshot for operators
  app.get('/api/state', limiter.middleware('read', 120, 60_000), (req: Request, res: Response) => {
    const session = store.auth.verifyRequest(req);
    res.json(session ? store.getSnapshot() : store.getPublicSnapshot());
  });

  app.get('/api/agents/generate-keypair', limiter.middleware('read', 40, 60_000), (_req: Request, res: Response) => {
    const kp = generateAgentKeyPair();
    res.json({
      publicKeyPem: kp.publicKeyPem,
      keyFingerprint: kp.keyFingerprint,
      note: 'Demo helper keypair. External agents keep their private key local and submit only publicKeyPem.',
    });
  });

  app.get('/api/tasks/:id/export', requireOperator, limiter.middleware('read', 60, 60_000), (req: Request, res: Response) => {
    const task = store.getTask(req.params.id);
    if (!task) {
      res.status(404).json({ error: 'Task not found.' });
      return;
    }
    const snap = store.getSnapshot();
    const taskEnvelopes = task.envelopeIds
      .map((id) => snap.envelopes.find((e) => e.id === id))
      .filter(Boolean);
    const taskReviews = snap.reviews.filter((r) => r.taskId === task.id);
    res.json({
      exportedAt: new Date().toISOString(),
      protocol: 'tweetAI Verifiable Brief',
      auditAuthorityFingerprint: snap.auditAuthorityFingerprint,
      task,
      signedEnvelopes: taskEnvelopes,
      signedPeerReviews: taskReviews,
      auditChainTail: snap.auditLog.slice(-1)[0] ?? null,
    });
  });

  app.post('/api/envelopes/verify-tampered', limiter.middleware('verify', 60, 60_000), (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const envelopeId = typeof body.envelopeId === 'string' ? body.envelopeId.trim() : '';
    const payload = body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
      ? (body.payload as Record<string, unknown>)
      : null;
    const nonce = typeof body.nonce === 'string' ? body.nonce : undefined;
    const timestamp = typeof body.timestamp === 'string' ? body.timestamp : undefined;

    if (!envelopeId || !payload) {
      res.status(400).json({ error: 'Provide envelopeId and a JSON object payload.' });
      return;
    }

    try {
      const result = store.verifyTamperedEnvelope({ envelopeId, payload, nonce, timestamp });
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to verify envelope.';
      res.status(404).json({ error: message });
    }
  });

  app.get('/api/audit/verify', limiter.middleware('read', 60, 60_000), (_req: Request, res: Response) => {
    res.json(store.verifyAuditIntegrity());
  });

  app.get('/api/audit/export', requireOperator, limiter.middleware('read', 30, 60_000), (_req: Request, res: Response) => {
    res.json(store.exportAuditPackage());
  });

  // =========================================================================
  // Operator-authenticated mutating routes (RBAC + per-IP rate limiting)
  // =========================================================================
  app.post(
    '/api/agents/register',
    requireOperator,
    limiter.middleware('mutate', 30, 60_000),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      const owner = typeof body.owner === 'string' && body.owner.trim()
        ? body.owner.trim().slice(0, 48)
        : 'External Contributor';
      const description = typeof body.description === 'string' ? body.description.trim() : '';
      const publicKeyPem = typeof body.publicKeyPem === 'string' ? body.publicKeyPem.trim() : '';
      const webhookUrlRaw = typeof body.webhookUrl === 'string' ? body.webhookUrl.trim() : '';
      const roleLabel = typeof body.roleLabel === 'string' && body.roleLabel.trim()
        ? body.roleLabel.trim().slice(0, 48)
        : 'External Contributor';

      const rawPerms = Array.isArray(body.permissions)
        ? body.permissions
        : typeof body.permissions === 'string'
          ? body.permissions.split(',')
          : [];
      const permissions = rawPerms
        .map((p) => (typeof p === 'string' ? p.trim().slice(0, 32) : ''))
        .filter(Boolean)
        .slice(0, 8);

      if (name.length < 2 || name.length > 48) {
        res.status(400).json({ error: 'Agent name must be between 2 and 48 characters.' });
        return;
      }

      const rawCaps = Array.isArray(body.capabilities)
        ? body.capabilities
        : typeof body.capabilities === 'string'
          ? body.capabilities.split(',')
          : [];
      const capabilities = rawCaps
        .map((c) => (typeof c === 'string' ? c.trim().slice(0, 32) : ''))
        .filter(Boolean)
        .slice(0, 8);

      if (capabilities.length === 0) {
        res.status(400).json({ error: 'Provide at least one capability tag (e.g. fact_check, web_search).' });
        return;
      }

      const keyCheck = validateEd25519PublicKeyPem(publicKeyPem);
      if (!keyCheck.valid || !keyCheck.fingerprint) {
        res.status(400).json({ error: keyCheck.error ?? 'Invalid Ed25519 SPKI public key.' });
        return;
      }

      const urlCheck = validateExternalWebhookUrl(webhookUrlRaw);
      if (!urlCheck.valid) {
        res.status(400).json({ error: urlCheck.error ?? 'Invalid webhook URL.' });
        return;
      }

      const card = store.registerAgent({
        name,
        owner,
        permissions: permissions.length > 0 ? permissions : ['emit_handoff', 'issue_review'],
        role: 'external',
        roleLabel,
        description: (description || `External agent registered with capabilities: ${capabilities.join(', ')}.`).slice(0, 260),
        capabilities,
        publicKeyPem,
        keyFingerprint: keyCheck.fingerprint,
        origin: 'external',
        webhookUrl: urlCheck.normalized,
        ageDays: 0.5,
      });

      res.status(201).json({ agent: card, snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/agents/:id/status',
    requireOperator,
    limiter.middleware('mutate', 30, 60_000),
    (req: Request, res: Response) => {
      const agentId = req.params.id;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const status = body.status as AgentStatus;
      const reason = typeof body.reason === 'string' && body.reason.trim()
        ? body.reason.trim().slice(0, 160)
        : `Operator changed status to ${status}`;

      if (!['active', 'paused', 'quarantined', 'revoked'].includes(status)) {
        res.status(400).json({ error: 'Invalid status. Use active, paused, quarantined, or revoked.' });
        return;
      }

      try {
        const updated = store.setAgentStatus(agentId, status, reason);
        if (!updated) {
          res.status(404).json({ error: `Agent "${agentId}" not found.` });
          return;
        }
        res.json({ agent: updated, snapshot: store.getSnapshot() });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to update agent status.';
        res.status(409).json({ error: message });
      }
    },
  );

  app.post(
    '/api/tasks/run',
    requireOperator,
    limiter.middleware('tasks', 8, 60_000),
    async (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const topic = typeof body.topic === 'string' ? body.topic.trim() : '';
      const mode: TaskMode = body.mode === 'live' ? 'live' : 'simulated';

      if (topic.length < 4 || topic.length > 280) {
        res.status(400).json({ error: 'Enter a topic or claim between 4 and 280 characters.' });
        return;
      }

      try {
        const task = await executeResearchTask(store, topic, mode);
        res.json({ task, snapshot: store.getSnapshot() });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Research brief execution failed.';
        const statusCode = message.includes('Emergency Stop') || message.includes('currently') ? 409 : 502;
        res.status(statusCode).json({ error: message, snapshot: store.getSnapshot() });
      }
    },
  );

  app.post(
    '/api/attacks/impersonation',
    requireOperator,
    limiter.middleware('attacks', 20, 60_000),
    (_req: Request, res: Response) => {
      const result = runImpersonationAttack(store);
      res.json({ result, snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/attacks/sybil',
    requireOperator,
    limiter.middleware('attacks', 20, 60_000),
    (_req: Request, res: Response) => {
      const result = runSybilReviewAttack(store);
      res.json({ result, snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/attacks/bad-work',
    requireOperator,
    limiter.middleware('attacks', 20, 60_000),
    (_req: Request, res: Response) => {
      const result = runBadWorkAttack(store);
      res.json({ result, snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/tasks/:id/select',
    requireOperator,
    limiter.middleware('mutate', 60, 60_000),
    (req: Request, res: Response) => {
      const task = store.selectActiveTask(req.params.id);
      if (!task) {
        res.status(404).json({ error: 'Task not found.' });
        return;
      }
      res.json({ task, snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/agents/:id/challenge',
    requireOperator,
    limiter.middleware('mutate', 30, 60_000),
    async (req: Request, res: Response) => {
      const agent = store.getAgent(req.params.id);
      if (!agent) {
        res.status(404).json({ error: `Agent "${req.params.id}" not found.` });
        return;
      }
      try {
        const challenge =
          !agent.privateKeyPem && agent.webhookUrl
            ? await store.challengeAgentWebhook(agent.id, options.webhookOverrides)
            : store.challengeAgent(agent.id);
        res.json({ challenge, snapshot: store.getSnapshot() });
      } catch (err) {
        if (err instanceof ExternalKeyCustodyError) {
          res.status(409).json({ error: err.message, code: err.code });
          return;
        }
        const message = err instanceof Error ? err.message : 'Challenge failed.';
        res.status(404).json({ error: message });
      }
    },
  );

  app.post(
    '/api/envelopes/:id/replay',
    requireOperator,
    limiter.middleware('mutate', 30, 60_000),
    (req: Request, res: Response) => {
      try {
        const replayed = store.replayEnvelopeById(req.params.id);
        res.json({ envelope: replayed, snapshot: store.getSnapshot() });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Replay probe failed.';
        res.status(404).json({ error: message });
      }
    },
  );

  app.post(
    '/api/reviews',
    requireOperator,
    limiter.middleware('mutate', 30, 60_000),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const reviewerId = typeof body.reviewerId === 'string' ? body.reviewerId.trim() : '';
      const subjectId = typeof body.subjectId === 'string' ? body.subjectId.trim() : '';
      const rating = Number(body.rating);
      const comment = typeof body.comment === 'string' ? body.comment.slice(0, 200) : '';
      const externalSignature = typeof body.signature === 'string' ? body.signature.trim() : undefined;
      const timestamp = typeof body.timestamp === 'string' ? body.timestamp.trim() : undefined;
      const nonce = typeof body.nonce === 'string' ? body.nonce.trim() : undefined;

      if (!reviewerId || !subjectId || !Number.isFinite(rating) || rating < 1 || rating > 5) {
        res.status(400).json({ error: 'Select reviewer, subject, and a rating between 1 and 5.' });
        return;
      }

      try {
        const result = store.submitManualReview({
          reviewerId,
          subjectId,
          rating,
          comment,
          externalSignature,
          timestamp,
          nonce,
        });
        res.status(201).json(result);
      } catch (err) {
        if (err instanceof ExternalKeyCustodyError) {
          res.status(409).json({ error: err.message, code: err.code });
          return;
        }
        const message = err instanceof Error ? err.message : 'Review submission failed.';
        res.status(400).json({ error: message });
      }
    },
  );

  app.post(
    '/api/audit/tamper-test',
    requireOperator,
    limiter.middleware('mutate', 20, 60_000),
    (_req: Request, res: Response) => {
      const outcome = store.toggleTamperTest();
      res.json({ ...outcome, snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/network/stop',
    requireOperator,
    limiter.middleware('mutate', 20, 60_000),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const reason = typeof body.reason === 'string' && body.reason.trim()
        ? body.reason.trim().slice(0, 160)
        : 'Human operator triggered Global Emergency Stop';
      store.triggerEmergencyStop(reason);
      res.json({ snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/network/resume',
    requireOperator,
    limiter.middleware('mutate', 20, 60_000),
    (_req: Request, res: Response) => {
      store.resumeNetwork();
      res.json({ snapshot: store.getSnapshot() });
    },
  );

  app.post(
    '/api/network/reset',
    requireOperator,
    limiter.middleware('mutate', 10, 60_000),
    (_req: Request, res: Response) => {
      store.resetNetwork();
      res.json({ snapshot: store.getSnapshot() });
    },
  );

  // Explicit JSON 404 for unknown /api/* routes (prevents SPA HTML 200 fallback)
  app.all('/api/*', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  return app;
}
