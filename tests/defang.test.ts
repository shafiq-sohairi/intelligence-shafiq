import { describe, expect, it } from 'vitest';
import {
  defangIndicator,
  detectOmniboxIntent,
  extractCveIds,
  refangIndicator,
  toSafeFtsQuery,
} from '../src/lib/defang';

describe('IOC Defanging & Entity Extraction', () => {
  it('defangs malicious URLs, domains, and IPs while leaving hashes intact', () => {
    expect(defangIndicator('https://evil.example.com/dropper.exe', 'url')).toBe(
      'hxxps://evil[.]example[.]com/dropper[.]exe'
    );
    expect(defangIndicator('http://198.51.100.42:8080/c2', 'ip:port')).toBe(
      'hxxp://198[.]51[.]100[.]42:8080/c2'
    );

    const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    expect(defangIndicator(sha256, 'sha256_hash')).toBe(sha256);
  });

  it('refangs analyst-pasted defanged indicators for search lookup', () => {
    expect(refangIndicator('hxxps://bad[.]actor[.]org/payload')).toBe(
      'https://bad.actor.org/payload'
    );
  });

  it('extracts unique normalized CVE IDs sorted newest first', () => {
    const text =
      'Patch released for cve-2024-3094 and CVE-2026-10241 alongside duplicate CVE-2024-3094.';
    expect(extractCveIds(text)).toEqual(['CVE-2026-10241', 'CVE-2024-3094']);
  });

  it('classifies omnibox intents accurately', () => {
    expect(detectOmniboxIntent('cve-2025-29927')).toEqual({
      kind: 'cve',
      value: 'CVE-2025-29927',
    });
    expect(detectOmniboxIntent('GHSA-f82v-jwr5-mffw').kind).toBe('ghsa');
    expect(
      detectOmniboxIntent('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').kind
    ).toBe('hash');
    expect(detectOmniboxIntent('198[.]51[.]100[.]12:443')).toEqual({
      kind: 'ip',
      value: '198.51.100.12:443',
    });
  });

  it('neutralizes special SQLite FTS5 syntax characters in user queries', () => {
    const q = toSafeFtsQuery('next.js "middleware" OR -bypass:');
    expect(q).toContain('"next.js"*');
    expect(q).not.toContain('""');
  });
});
