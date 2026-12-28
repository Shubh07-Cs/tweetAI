import fs from 'node:fs';
import path from 'node:path';

/**
 * Storage boundary interface so single-node atomic disk persistence
 * can be swapped cleanly for PostgreSQL / Cloud SQL or Firestore
 * when deploying across multiple horizontal replicas.
 */
export interface PersistenceAdapter<T> {
  load(): T | null;
  save(state: T): void;
  flush(): void;
  clear(): void;
  describe(): string;
}

export class AtomicFileAdapter<T> implements PersistenceAdapter<T> {
  private readonly filePath: string;
  private pendingState: T | null = null;
  private writeTimer: NodeJS.Timeout | null = null;
  private readonly debounceMs: number;

  constructor(filePath: string, debounceMs = 150) {
    this.filePath = path.resolve(filePath);
    this.debounceMs = debounceMs;
  }

  public describe(): string {
    return `atomic-file:${path.basename(this.filePath)}`;
  }

  public load(): T | null {
    try {
      if (!fs.existsSync(this.filePath)) {
        return null;
      }
      const raw = fs.readFileSync(this.filePath, 'utf8');
      if (!raw.trim()) return null;
      return JSON.parse(raw) as T;
    } catch {
      // Corrupt or unreadable snapshot; caller falls back to clean baseline seed
      return null;
    }
  }

  public save(state: T): void {
    this.pendingState = state;
    if (this.writeTimer) {
      return;
    }
    this.writeTimer = setTimeout(() => {
      this.flush();
    }, this.debounceMs);
    this.writeTimer.unref?.();
  }

  public flush(): void {
    if (this.writeTimer) {
      clearTimeout(this.writeTimer);
      this.writeTimer = null;
    }
    if (this.pendingState === null) {
      return;
    }
    const payload = this.pendingState;
    this.pendingState = null;
    this.writeAtomicSync(payload);
  }

  public clear(): void {
    if (this.writeTimer) {
      clearTimeout(this.writeTimer);
      this.writeTimer = null;
    }
    this.pendingState = null;
    try {
      if (fs.existsSync(this.filePath)) {
        fs.unlinkSync(this.filePath);
      }
    } catch {
      // Ignore missing/locked cleanup during reset
    }
  }

  private writeAtomicSync(state: T): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(state);
    fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
  }
}

export class MemoryPersistenceAdapter<T> implements PersistenceAdapter<T> {
  private snapshot: T | null = null;
  public describe(): string {
    return 'memory';
  }
  public load(): T | null {
    return this.snapshot;
  }
  public save(state: T): void {
    this.snapshot = state;
  }
  public flush(): void {
    // No-op
  }
  public clear(): void {
    this.snapshot = null;
  }
}
