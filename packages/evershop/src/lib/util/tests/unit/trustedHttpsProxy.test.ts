import { describe, expect, it } from '@jest/globals';
import type { IncomingHttpHeaders } from 'node:http';
import { applyTrustedHttpsProxy } from '../../trustedHttpsProxy.js';

describe('trusted HTTPS proxy', () => {
  const token = 'synthetic-test-token';

  it('accepts trusted HTTPS edge and verified client IP', () => {
    const headers: IncomingHttpHeaders = {
      'x-internship-https-edge': token,
      'x-internship-client-ip': '192.0.2.1'
    };

    expect(applyTrustedHttpsProxy(headers, 'POST', token)).toBe(true);
    expect(headers['x-forwarded-proto']).toBe('https');
    expect(headers['x-forwarded-for']).toBe('192.0.2.1');
    expect(headers['x-internship-https-edge']).toBeUndefined();
  });

  it('rejects a spoofed edge token', () => {
    const headers: IncomingHttpHeaders = {
      'x-internship-https-edge': 'fake',
      'x-forwarded-proto': 'https'
    };

    expect(applyTrustedHttpsProxy(headers, 'POST', token)).toBe(false);
    expect(headers['x-forwarded-proto']).toBe('http');
  });

  it('preserves unsigned load balancer health checks', () => {
    expect(applyTrustedHttpsProxy({}, 'GET', token)).toBe(true);
  });

  it('rejects invalid client addresses', () => {
    expect(applyTrustedHttpsProxy({
      'x-internship-https-edge': token,
      'x-internship-client-ip': 'invalid'
    }, 'POST', token)).toBe(false);
  });
});
