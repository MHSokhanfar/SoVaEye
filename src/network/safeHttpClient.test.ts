import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import tls from 'node:tls';
import {
  SafeNetworkError,
  classifyIpAddress,
  defaultPinnedTransport,
  inspectPinnedTlsCertificate,
  isPrivateOrReservedIp,
  resolveAndValidateTarget,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type ValidatedTargetResolution,
} from './safeHttpClient.ts';

function makeDnsResolver(
  records: Record<string, { v4?: string[]; v6?: string[]; err?: Error }>
): { resolver: DnsResolverAdapter; calls: Array<{ type: 'A' | 'AAAA'; hostname: string }> } {
  const calls: Array<{ type: 'A' | 'AAAA'; hostname: string }> = [];
  const resolver: DnsResolverAdapter = {
    async resolve4(hostname: string) {
      calls.push({ type: 'A', hostname });
      const entry = records[hostname];
      if (!entry) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      if (entry.err) throw entry.err;
      if (!entry.v4 || entry.v4.length === 0) {
        throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      }
      return [...entry.v4];
    },
    async resolve6(hostname: string) {
      calls.push({ type: 'AAAA', hostname });
      const entry = records[hostname];
      if (!entry) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      if (entry.err) throw entry.err;
      if (!entry.v6 || entry.v6.length === 0) {
        throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      }
      return [...entry.v6];
    },
  };
  return { resolver, calls };
}

test('1. Allows public IPv4 destinations and pins resolved IPv4 address', async () => {
  const { resolver } = makeDnsResolver({
    'public.example': { v4: ['93.184.216.34'] },
  });

  const res = await resolveAndValidateTarget('https://public.example/app', {
    dnsResolver: resolver,
  });

  assert.equal(res.originalHostname, 'public.example');
  assert.equal(res.pinnedAddress.address, '93.184.216.34');
  assert.equal(res.pinnedAddress.family, 4);
  assert.equal(res.allValidatedAddresses.length, 1);

  const literal = await resolveAndValidateTarget('https://93.184.216.34/status', {
    dnsResolver: resolver,
  });
  assert.equal(literal.isIpLiteral, true);
  assert.equal(literal.pinnedAddress.address, '93.184.216.34');
  assert.equal(literal.pinnedAddress.family, 4);
});

test('2. Allows public IPv6 destinations and pins resolved IPv6 address', async () => {
  const { resolver } = makeDnsResolver({
    'ipv6-only.example': { v6: ['2606:2800:220:1:248:1893:25c8:1946'] },
  });

  const res = await resolveAndValidateTarget('https://ipv6-only.example/', {
    dnsResolver: resolver,
  });

  assert.equal(res.originalHostname, 'ipv6-only.example');
  assert.equal(res.pinnedAddress.address, '2606:2800:220:1:248:1893:25c8:1946');
  assert.equal(res.pinnedAddress.family, 6);

  const literal = await resolveAndValidateTarget('https://[2606:2800:220:1:248:1893:25c8:1946]/', {
    dnsResolver: resolver,
  });
  assert.equal(literal.isIpLiteral, true);
  assert.equal(literal.pinnedAddress.family, 6);
  assert.equal(literal.originalHostname, '2606:2800:220:1:248:1893:25c8:1946');
});

test('3. Rejects private, CGNAT, unspecified, multicast, and reserved IPv4 destinations', async () => {
  const blockedIpv4 = [
    '10.0.0.1',
    '10.255.255.254',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.0.1',
    '192.168.1.50',
    '100.64.0.1',
    '100.127.255.254',
    '0.0.0.0',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
    '192.0.2.10',
    '198.18.0.1',
  ];

  for (const ip of blockedIpv4) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
    await assert.rejects(
      () => resolveAndValidateTarget(`http://${ip}/`),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.code, 'PROHIBITED_DESTINATION');
        assert.equal(err.statusCode, 403);
        assert.ok(!err.publicMessage.includes(ip), 'Public message must not leak IP');
        return true;
      }
    );
  }
});

test('4. Rejects loopback IPv4, loopback IPv6 (including bracketed URL), and localhost hostnames', async () => {
  const targets = [
    'http://127.0.0.1/',
    'http://127.0.0.2:8080/',
    'http://127.255.255.254/',
    'http://[::1]/',
    'http://[0:0:0:0:0:0:0:1]:3000/',
    'http://localhost/',
    'https://api.localhost/',
    'http://ip6-localhost/',
  ];

  for (const url of targets) {
    await assert.rejects(
      () => resolveAndValidateTarget(url),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.ok(
          err.code === 'PROHIBITED_DESTINATION' || err.code === 'PROHIBITED_HOSTNAME',
          `Unexpected error code ${err.code} for ${url}`
        );
        assert.equal(err.statusCode, 403);
        return true;
      }
    );
  }
});

test('5. Rejects IPv4 and IPv6 link-local addresses (including full fe80::/10 range)', async () => {
  const linkLocalIps = ['169.254.0.1', '169.254.12.34', 'fe80::1', 'fe90::1', 'febf::abcd', 'fe80::1%eth0'];
  for (const ip of linkLocalIps) {
    const cls = classifyIpAddress(ip);
    assert.equal(cls.allowed, false, `Expected link-local ${ip} to be blocked`);
  }

  await assert.rejects(
    () => resolveAndValidateTarget('http://[fe80::1]/'),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );
  await assert.rejects(
    () => resolveAndValidateTarget('http://169.254.1.1/'),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );
});

test('6. Rejects cloud metadata endpoints (IPv4, IPv6 AWS ULA, and metadata hostnames)', async () => {
  const metadataUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://[fd00:ec2::254]/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://metadata.goog/',
    'http://metadata/',
    'http://instance-data/',
  ];

  for (const url of metadataUrls) {
    await assert.rejects(
      () => resolveAndValidateTarget(url),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.statusCode, 403);
        assert.ok(err.code === 'PROHIBITED_DESTINATION' || err.code === 'PROHIBITED_HOSTNAME');
        return true;
      }
    );
  }
});

test('7. Rejects hostname when DNS returns mixed public and private A/AAAA addresses', async () => {
  const { resolver: mixedV4 } = makeDnsResolver({
    'mixed-v4.example': { v4: ['93.184.216.34', '10.0.0.8'] },
  });

  await assert.rejects(
    () => resolveAndValidateTarget('https://mixed-v4.example/', { dnsResolver: mixedV4 }),
    (err: unknown) => {
      assert.ok(err instanceof SafeNetworkError);
      assert.equal(err.code, 'PROHIBITED_DESTINATION');
      assert.equal(err.statusCode, 403);
      assert.ok(!err.publicMessage.includes('10.0.0.8'), 'Must not leak internal resolved IP');
      return true;
    }
  );

  const { resolver: mixedV4V6 } = makeDnsResolver({
    'mixed-dual.example': {
      v4: ['93.184.216.34'],
      v6: ['2606:2800:220:1:248:1893:25c8:1946', 'fd00:ec2::254'],
    },
  });

  await assert.rejects(
    () => resolveAndValidateTarget('https://mixed-dual.example/', { dnsResolver: mixedV4V6 }),
    (err: unknown) => {
      assert.ok(err instanceof SafeNetworkError);
      assert.equal(err.code, 'PROHIBITED_DESTINATION');
      assert.ok(!err.publicMessage.includes('fd00:ec2::254'), 'Must not leak internal IPv6');
      return true;
    }
  );
});

test('8. Eliminates DNS Rebinding / TOCTOU: DNS flip after validation cannot alter dialed IP', async () => {
  let dnsLookupCount = 0;
  let currentDnsAnswer = '93.184.216.34';

  const rebindingResolver: DnsResolverAdapter = {
    async resolve4() {
      dnsLookupCount += 1;
      const answer = currentDnsAnswer;
      // Immediately rebind DNS to cloud metadata / loopback right after first lookup!
      currentDnsAnswer = '169.254.169.254';
      return [answer];
    },
    async resolve6() {
      throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
    },
  };

  const dialedRequests: PinnedTransportRequestOptions[] = [];
  const mockTransport: PinnedTransportAdapter = {
    async request(opts) {
      dialedRequests.push(opts);
      return {
        statusCode: 200,
        headers: { 'content-type': 'text/html' },
        setCookieHeaders: [],
        body: '<html>ok</html>',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  // Step 1: Initial validation resolves & pins 93.184.216.34; attacker flips DNS to 169.254.169.254
  const prevalidated = await resolveAndValidateTarget('https://rebind-victim.example/', {
    dnsResolver: rebindingResolver,
  });
  assert.equal(prevalidated.pinnedAddress.address, '93.184.216.34');
  assert.equal(dnsLookupCount, 1);

  // Step 2: Primary GET + same-origin /.well-known/security.txt reuse the pinned IP with ZERO new DNS queries
  const primary = await safeHttpRequest('https://rebind-victim.example/', {
    prevalidatedResolution: prevalidated,
    dnsResolver: rebindingResolver,
    transport: mockTransport,
  });
  const secTxt = await safeHttpRequest('https://rebind-victim.example/.well-known/security.txt', {
    prevalidatedResolution: prevalidated,
    dnsResolver: rebindingResolver,
    transport: mockTransport,
  });

  assert.equal(dnsLookupCount, 1, 'DNS must NOT be re-queried after initial validation');
  assert.equal(dialedRequests.length, 2);
  assert.equal(dialedRequests[0].pinnedAddress.address, '93.184.216.34');
  assert.equal(dialedRequests[1].pinnedAddress.address, '93.184.216.34');
  assert.equal(dialedRequests[1].url.pathname, '/.well-known/security.txt');
  assert.equal(primary.connectedAddress, '93.184.216.34');
  assert.equal(secTxt.connectedAddress, '93.184.216.34');

  // Step 3: If a fresh unpinned validation runs now (after rebinding to 169.254.169.254), it MUST be blocked
  await assert.rejects(
    () =>
      safeHttpRequest('https://rebind-victim.example/', {
        dnsResolver: rebindingResolver,
        transport: mockTransport,
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );
});

test('9. Blocks redirects to private IP literals and hostnames resolving to private IPs', async () => {
  const { resolver } = makeDnsResolver({
    'start.example': { v4: ['93.184.216.34'] },
    'internal-alias.example': { v4: ['192.168.10.20'] },
  });

  const dialedHosts: string[] = [];
  const redirectToLiteralTransport: PinnedTransportAdapter = {
    async request(opts) {
      dialedHosts.push(`${opts.originalHostname}@${opts.pinnedAddress.address}`);
      return {
        statusCode: 302,
        headers: { location: 'http://10.0.0.5/admin' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  await assert.rejects(
    () =>
      safeHttpRequest('http://start.example/', {
        dnsResolver: resolver,
        transport: redirectToLiteralTransport,
        followRedirects: true,
      }),
    (err: unknown) => {
      assert.ok(err instanceof SafeNetworkError);
      assert.equal(err.code, 'PROHIBITED_DESTINATION');
      assert.equal(err.statusCode, 403);
      return true;
    }
  );
  assert.deepEqual(dialedHosts, ['start.example@93.184.216.34'], 'Must NEVER dial redirected private IP');

  const dialedHosts2: string[] = [];
  const redirectToPrivateDnsTransport: PinnedTransportAdapter = {
    async request(opts) {
      dialedHosts2.push(`${opts.originalHostname}@${opts.pinnedAddress.address}`);
      return {
        statusCode: 302,
        headers: { location: 'https://internal-alias.example/secret' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  await assert.rejects(
    () =>
      safeHttpRequest('https://start.example/', {
        dnsResolver: resolver,
        transport: redirectToPrivateDnsTransport,
        followRedirects: true,
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );
  assert.deepEqual(dialedHosts2, ['start.example@93.184.216.34']);
});

test('10. Blocks redirects to cloud metadata endpoints (IP and hostname)', async () => {
  const { resolver } = makeDnsResolver({
    'app.example': { v4: ['93.184.216.34'] },
  });

  for (const location of [
    'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://[fd00:ec2::254]/latest/meta-data/',
  ]) {
    let calls = 0;
    const transport: PinnedTransportAdapter = {
      async request(opts) {
        calls += 1;
        return {
          statusCode: 302,
          headers: { location },
          setCookieHeaders: [],
          body: '',
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      },
    };

    await assert.rejects(
      () =>
        safeHttpRequest('http://app.example/', {
          dnsResolver: resolver,
          transport,
          followRedirects: true,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.statusCode, 403);
        assert.ok(err.code === 'PROHIBITED_DESTINATION' || err.code === 'PROHIBITED_HOSTNAME');
        return true;
      }
    );
    assert.equal(calls, 1, `Must never dial metadata redirect target ${location}`);
  }
});

test('11. Detects redirect loops, enforces max redirect limit, blocks HTTPS->HTTP downgrade & out-of-scope redirects', async () => {
  const { resolver } = makeDnsResolver({
    'loop.example': { v4: ['93.184.216.34'] },
    'other-public.example': { v4: ['93.184.216.35'] },
  });

  // A -> B -> A loop
  const loopTransport: PinnedTransportAdapter = {
    async request(opts) {
      const next = opts.url.pathname === '/a' ? '/b' : '/a';
      return {
        statusCode: 302,
        headers: { location: next },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  await assert.rejects(
    () =>
      safeHttpRequest('https://loop.example/a', {
        dnsResolver: resolver,
        transport: loopTransport,
        allowedDomains: ['loop.example'],
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'REDIRECT_LOOP'
  );

  // Exceeding redirect limit (>3)
  let hopIdx = 0;
  const chainTransport: PinnedTransportAdapter = {
    async request(opts) {
      hopIdx += 1;
      return {
        statusCode: 302,
        headers: { location: `/hop-${hopIdx}` },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  await assert.rejects(
    () =>
      safeHttpRequest('https://loop.example/start', {
        dnsResolver: resolver,
        transport: chainTransport,
        maxRedirects: 3,
        allowedDomains: ['loop.example'],
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'REDIRECT_LIMIT_EXCEEDED'
  );

  // HTTPS -> HTTP protocol downgrade
  const downgradeTransport: PinnedTransportAdapter = {
    async request(opts) {
      return {
        statusCode: 301,
        headers: { location: 'http://loop.example/insecure' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  await assert.rejects(
    () =>
      safeHttpRequest('https://loop.example/', {
        dnsResolver: resolver,
        transport: downgradeTransport,
        allowProtocolDowngrade: false,
        allowedDomains: ['loop.example'],
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'REDIRECT_PROTOCOL_DOWNGRADE'
  );

  // Out-of-scope public domain redirect blocked when allowedDomains is enforced
  const outOfScopeTransport: PinnedTransportAdapter = {
    async request(opts) {
      return {
        statusCode: 302,
        headers: { location: 'https://other-public.example/' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };

  await assert.rejects(
    () =>
      safeHttpRequest('https://loop.example/', {
        dnsResolver: resolver,
        transport: outOfScopeTransport,
        allowedDomains: ['loop.example'],
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'UNAUTHORIZED_REDIRECT_SCOPE'
  );
});

test('12. Rejects IPv4-mapped IPv6 addresses (dotted & hex), NAT64, Teredo, 6to4, and documentation ranges', async () => {
  const blockedIpv6 = [
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:7f00:0001',
    '0:0:0:0:0:ffff:127.0.0.1',
    '0000:0000:0000:0000:0000:ffff:a9fe:a9fe',
    '::ffff:169.254.169.254',
    '::ffff:10.0.0.1',
    '::ffff:93.184.216.34',
    '64:ff9b::127.0.0.1',
    '2001:db8::1',
    '2001::1',
    '2002:7f00:0001::1',
    '::',
  ];

  for (const ip of blockedIpv6) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
  }

  const { resolver } = makeDnsResolver({
    'mapped-hex.example': { v6: ['::ffff:7f00:1'] },
  });

  await assert.rejects(
    () => resolveAndValidateTarget('https://mapped-hex.example/', { dnsResolver: resolver }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );

  await assert.rejects(
    () => resolveAndValidateTarget('http://[::ffff:127.0.0.1]/'),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );
});

test('13. Handles DNS resolution failures and timeouts cleanly with sanitized errors', async () => {
  const { resolver } = makeDnsResolver({});
  await assert.rejects(
    () => resolveAndValidateTarget('https://nonexistent.invalid/', { dnsResolver: resolver }),
    (err: unknown) => {
      assert.ok(err instanceof SafeNetworkError);
      assert.equal(err.code, 'DNS_RESOLUTION_FAILED');
      assert.equal(err.statusCode, 502);
      assert.ok(!err.publicMessage.includes('ENOTFOUND'));
      return true;
    }
  );

  const slowResolver: DnsResolverAdapter = {
    resolve4: () => new Promise(() => undefined),
    resolve6: () => new Promise(() => undefined),
  };

  await assert.rejects(
    () =>
      resolveAndValidateTarget('https://slow-dns.example/', {
        dnsResolver: slowResolver,
        dnsTimeoutMs: 50,
      }),
    (err: unknown) => {
      assert.ok(err instanceof SafeNetworkError);
      assert.equal(err.code, 'DNS_RESOLUTION_FAILED');
      return true;
    }
  );
});

test('14. Sanitizes connection failures after successful validation without leaking internal IPs', async () => {
  // Dial an unused local port via defaultPinnedTransport directly so we trigger a real ECONNREFUSED
  const closedServer = http.createServer();
  await new Promise<void>((resolve) => closedServer.listen(0, '127.0.0.1', () => resolve()));
  const addr = closedServer.address();
  assert.ok(addr && typeof addr === 'object');
  const closedPort = addr.port;
  await new Promise<void>((resolve) => closedServer.close(() => resolve()));

  await assert.rejects(
    () =>
      defaultPinnedTransport.request({
        url: new URL(`http://validated-target.invalid:${closedPort}/health`),
        method: 'GET',
        headers: {},
        originalHostname: 'validated-target.invalid',
        port: closedPort,
        protocol: 'http:',
        isIpLiteral: false,
        pinnedAddress: { address: '127.0.0.1', family: 4 },
        timeoutMs: 2000,
        maxResponseBytes: 16_384,
        truncateOnLimit: true,
      }),
    (err: unknown) => {
      assert.ok(err instanceof SafeNetworkError);
      assert.equal(err.code, 'CONNECTION_FAILED');
      assert.equal(err.statusCode, 502);
      assert.ok(!err.publicMessage.includes('127.0.0.1'), 'Must not leak target IP in public message');
      assert.ok(!err.publicMessage.includes('ECONNREFUSED'), 'Must not leak OS socket error code');
      return true;
    }
  );
});

test('15. Real TCP socket verification: defaultPinnedTransport dials pinned IP directly without DNS, preserves Host header, and caps streaming response bytes', async () => {
  const receivedHeaders: Array<Record<string, string | string[] | undefined>> = [];
  const receivedUrls: string[] = [];

  const server = http.createServer((req, res) => {
    receivedHeaders.push(req.headers);
    receivedUrls.push(req.url || '');
    if (req.url === '/large') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('A'.repeat(20_000));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Pinned-Check': 'ok',
    });
    res.end('<h1>Pinned Transport OK</h1>');
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const port = addr.port;

  try {
    // Hostname `rebind-proof.invalid` does NOT exist in DNS (RFC 2606 reserved).
    // Successful connection proves defaultPinnedTransport bypassed OS DNS completely and dialed pinned IP 127.0.0.1.
    const resp = await defaultPinnedTransport.request({
      url: new URL(`http://rebind-proof.invalid:${port}/verify?x=1`),
      method: 'GET',
      headers: { 'User-Agent': 'SoVaEye-Test/1.0' },
      originalHostname: 'rebind-proof.invalid',
      port,
      protocol: 'http:',
      isIpLiteral: false,
      pinnedAddress: { address: '127.0.0.1', family: 4 },
      timeoutMs: 3000,
      maxResponseBytes: 4096,
      truncateOnLimit: true,
    });

    assert.equal(resp.statusCode, 200);
    assert.equal(resp.connectedAddress, '127.0.0.1');
    assert.equal(resp.body, '<h1>Pinned Transport OK</h1>');
    assert.equal(resp.truncated, false);
    assert.equal(receivedUrls[0], '/verify?x=1');
    assert.equal(receivedHeaders[0].host, `rebind-proof.invalid:${port}`);

    // Verify streaming response size cap truncates cleanly at maxResponseBytes
    const largeResp = await defaultPinnedTransport.request({
      url: new URL(`http://rebind-proof.invalid:${port}/large`),
      method: 'GET',
      headers: {},
      originalHostname: 'rebind-proof.invalid',
      port,
      protocol: 'http:',
      isIpLiteral: false,
      pinnedAddress: { address: '127.0.0.1', family: 4 },
      timeoutMs: 3000,
      maxResponseBytes: 2048,
      truncateOnLimit: true,
    });

    assert.equal(largeResp.statusCode, 200);
    assert.equal(largeResp.truncated, true);
    assert.equal(Buffer.byteLength(largeResp.body, 'utf8'), 2048);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('16. Real TLS socket verification: inspectPinnedTlsCertificate connects to pinned IP without DNS and sends original hostname SNI', async () => {
  let observedSni: string | null = null;

  const tlsServer = tls.createServer({
    SNICallback(servername, cb) {
      observedSni = servername;
      // Reject after capturing SNI — no external cert files needed to prove pinned IP + SNI
      cb(new Error('SNI captured for test'));
    },
  });

  await new Promise<void>((resolve) => tlsServer.listen(0, '127.0.0.1', () => resolve()));
  const addr = tlsServer.address();
  assert.ok(addr && typeof addr === 'object');
  const port = addr.port;

  try {
    const prevalidated: ValidatedTargetResolution = {
      url: new URL(`https://sni-pinned-proof.invalid:${port}/`),
      originalHostname: 'sni-pinned-proof.invalid',
      port,
      protocol: 'https:',
      isIpLiteral: false,
      pinnedAddress: { address: '127.0.0.1', family: 4 },
      allValidatedAddresses: [{ address: '127.0.0.1', family: 4 }],
    };

    const snap = await inspectPinnedTlsCertificate(`https://sni-pinned-proof.invalid:${port}/`, {
      prevalidatedResolution: prevalidated,
      timeoutMs: 2500,
    });

    assert.equal(observedSni, 'sni-pinned-proof.invalid');
    assert.equal(snap.available, false);
    assert.equal(snap.hostname, 'sni-pinned-proof.invalid');
    assert.ok(
      snap.unavailableReason && !snap.unavailableReason.includes('127.0.0.1'),
      'TLS unavailableReason must not leak raw IP'
    );
  } finally {
    await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
  }
});
