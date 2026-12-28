import type { Response } from 'express';

export type SseScope = 'public' | 'operator';

interface SseClient {
  res: Response;
  scope: SseScope;
}

/**
 * Isolated Server-Sent Events fan-out bus with public/operator scoping
 * and graceful shutdown support so HTTP servers can drain open streams
 * cleanly on SIGTERM / SIGINT without leaking operator metadata.
 */
export class EventBus {
  private clients = new Set<SseClient>();
  private byResponse = new Map<Response, SseClient>();

  public addClient(res: Response, scope: SseScope = 'public'): void {
    const existing = this.byResponse.get(res);
    if (existing) {
      existing.scope = scope;
      return;
    }
    const client: SseClient = { res, scope };
    this.clients.add(client);
    this.byResponse.set(res, client);
  }

  public removeClient(res: Response): void {
    const client = this.byResponse.get(res);
    if (!client) return;
    this.clients.delete(client);
    this.byResponse.delete(res);
  }

  public clientCount(scope?: SseScope): number {
    if (!scope) return this.clients.size;
    let count = 0;
    for (const c of this.clients) {
      if (c.scope === scope) count += 1;
    }
    return count;
  }

  public broadcast(event: string, payload: unknown, targetScope?: SseScope): void {
    if (this.clients.size === 0) return;
    const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      if (targetScope && client.scope !== targetScope) continue;
      try {
        client.res.write(frame);
      } catch {
        this.clients.delete(client);
        this.byResponse.delete(client.res);
      }
    }
  }

  public closeAll(): void {
    for (const client of this.clients) {
      try {
        client.res.write('event: shutdown\ndata: {"reason":"server_restarting"}\n\n');
        client.res.end();
      } catch {
        // Socket may already be closed
      }
    }
    this.clients.clear();
    this.byResponse.clear();
  }
}
