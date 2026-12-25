import { describe, expect, it } from 'vitest';
import {
  parseC2IntelCsv,
  parseFeodoTrackerJson,
  parseMalwareBazaarCsv,
  parseSslblCsv,
  parseUrlhausCsv,
} from '../src/runner/connectors/abusech';
import { parseRssOrAtomXml } from '../src/runner/connectors/briefings';
import { parseEpssCsv } from '../src/runner/connectors/epss';
import { parseGhsaAdvisories } from '../src/runner/connectors/ghsa';
import { parseCisaKevEntries } from '../src/runner/connectors/kev';
import { parseNvdVulnerability } from '../src/runner/connectors/nvd';
import { parseGithubPocRepos } from '../src/runner/connectors/pocs';

describe('TI Feed Connector Parsers', () => {
  it('parses NVD API 2.0 CVE records including CVSS v3.1 and CPE 2.3 vendor/product pairs', () => {
    const parsed = parseNvdVulnerability({
      id: 'CVE-2026-0001',
      published: '2026-01-10T12:00:00.000',
      lastModified: '2026-01-11T12:00:00.000',
      vulnStatus: 'Analyzed',
      descriptions: [{ lang: 'en', value: 'Docker Engine privilege escalation.' }],
      metrics: {
        cvssMetricV31: [
          {
            cvssData: {
              baseScore: 8.8,
              baseSeverity: 'HIGH',
              vectorString: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
          },
        ],
      },
      weaknesses: [{ description: [{ lang: 'en', value: 'CWE-269' }] }],
      configurations: [
        {
          nodes: [
            {
              cpeMatch: [{ criteria: 'cpe:2.3:a:docker:docker:27.0.0:*:*:*:*:*:*:*' }],
            },
          ],
        },
      ],
    });

    expect(parsed.id).toBe('CVE-2026-0001');
    expect(parsed.cvssScore).toBe(8.8);
    expect(parsed.cpeVendors).toEqual(['docker']);
    expect(parsed.cpeProducts).toEqual(['docker']);
    expect(parsed.cweIds).toEqual(['CWE-269']);
  });

  it('parses FIRST EPSS CSV lines filtered against known CVEs', () => {
    const csv = `#model_version:v2025.03.14,score_date:2026-12-24T00:00:00+0000
cve,epss,percentile
CVE-2026-0001,0.81234,0.99120
CVE-1999-0001,0.00120,0.12000`;
    const rows = parseEpssCsv(csv, new Set(['CVE-2026-0001']));
    expect(rows).toEqual([{ cveId: 'CVE-2026-0001', epss: 0.81234, percentile: 0.9912 }]);
  });

  it('parses GitHub GHSA advisories and PoC repositories', () => {
    const advs = parseGhsaAdvisories([
      {
        ghsa_id: 'GHSA-1234-5678-9012',
        cve_id: 'CVE-2026-0001',
        summary: 'Test package advisory',
        severity: 'high',
        cvss: { score: 8.1 },
        published_at: '2026-01-10T00:00:00Z',
        updated_at: '2026-01-10T00:00:00Z',
        html_url: 'https://github.com/advisories/GHSA-1234-5678-9012',
        vulnerabilities: [
          {
            package: { ecosystem: 'npm', name: 'next' },
            vulnerable_version_range: '< 15.2.4',
            first_patched_version: '15.2.4',
          },
        ],
      },
    ]);
    expect(advs[0].ecosystem).toBe('npm');
    expect(advs[0].patchedVersions).toBe('15.2.4');

    const pocs = parseGithubPocRepos([
      {
        id: 55,
        full_name: 'sec/CVE-2026-0001-exploit',
        html_url: 'https://github.com/sec/CVE-2026-0001-exploit',
        description: 'Exploit PoC',
        stargazers_count: 19,
      },
    ]);
    expect(pocs[0].cveId).toBe('CVE-2026-0001');
  });

  it('parses URLhaus, MalwareBazaar, and RSS XML payloads', () => {
    const uh = parseUrlhausCsv(
      '# comment\n"1","2026-12-24 10:00:00","http://192.0.2.5/bin.sh","online","2026-12-24 10:05:00","malware_download","mirai,elf","https://urlhaus.abuse.ch/url/1/","tester"'
    );
    expect(uh).toHaveLength(1);
    expect(uh[0].malwareFamily).toBe('mirai');

    const sha = 'a'.repeat(64);
    const mb = parseMalwareBazaarCsv(
      `"2026-12-24 10:00:00","${sha}","md5","sha1","rep","sample.exe","exe","application/x-dosexec","AsyncRAT"`
    );
    expect(mb).toHaveLength(1);
    expect(mb[0].malwareFamily).toBe('AsyncRAT');

    const rss = parseRssOrAtomXml(
      'CISA',
      `<?xml version="1.0"?><rss version="2.0"><channel><item><title>Advisory for CVE-2026-0001</title><link>https://www.cisa.gov/a1</link><pubDate>Thu, 24 Dec 2026 08:00:00 GMT</pubDate><description>&lt;p&gt;Patch Docker immediately.&lt;/p&gt;</description></item></channel></rss>`
    );
    expect(rss).toHaveLength(1);
    expect(rss[0].summary).toBe('Patch Docker immediately.');

    const kev = parseCisaKevEntries([
      {
        cveID: 'CVE-2024-3094',
        vendorProject: 'XZ',
        product: 'XZ Utils',
        vulnerabilityName: 'XZ Utils Backdoor',
        dateAdded: '2024-03-29',
        shortDescription: 'Malicious build backdoor',
        requiredAction: 'Downgrade XZ Utils',
        dueDate: '2024-04-19',
        knownRansomwareCampaignUse: 'Unknown',
      },
    ]);
    expect(kev).toHaveLength(1);
    expect(kev[0].cveId).toBe('CVE-2024-3094');

    const feodo = parseFeodoTrackerJson([
      {
        ip_address: '198.51.100.42',
        port: 443,
        status: 'online',
        as_name: 'AMAZON-AES',
        first_seen: '2026-12-20 10:00:00',
        malware: 'QakBot',
      },
    ]);
    expect(feodo).toHaveLength(1);
    expect(feodo[0].iocValue).toBe('198.51.100.42:443');
    expect(feodo[0].malwareFamily).toBe('QakBot');

    const sslbl = parseSslblCsv(
      '# header\n2026-12-24 10:33:06,50651a66977ae38a8f2c99440d2d80d11f691eb4,PureRAT C&C'
    );
    expect(sslbl).toHaveLength(1);
    expect(sslbl[0].malwareFamily).toBe('PureRAT');

    const c2 = parseC2IntelCsv('#ip,ioc\n203.0.113.19,Possible Cobaltstrike C2 IP');
    expect(c2).toHaveLength(1);
    expect(c2[0].malwareFamily).toBe('Cobaltstrike');
  });
});
