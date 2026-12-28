export function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return iso;
  }
}

export function formatShortHash(hash: string, prefix = 10, suffix = 6): string {
  if (!hash) return '';
  if (hash.length <= prefix + suffix + 3) return hash;
  return `${hash.slice(0, prefix)}…${hash.slice(-suffix)}`;
}

export function formatScore(score: number): string {
  return Number.isFinite(score) ? score.toFixed(1) : '0.0';
}

export function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function statusLabel(status: string): string {
  switch (status) {
    case 'active':
      return 'Active';
    case 'paused':
      return 'Paused';
    case 'quarantined':
      return 'Quarantined';
    case 'revoked':
      return 'Revoked';
    case 'valid':
      return 'Signature Valid';
    case 'invalid_signature':
      return 'Invalid Signature';
    case 'replayed_nonce':
      return 'Replayed Nonce';
    case 'sender_revoked':
      return 'Sender Revoked';
    case 'sender_paused':
      return 'Sender Paused';
    case 'sender_quarantined':
      return 'Sender Quarantined';
    case 'network_stopped':
      return 'Network Stopped';
    default:
      return status.replace(/_/g, ' ');
  }
}

export function downloadJsonFile(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
