import {describe, expect, test} from 'vitest';
import {loadConfig} from './config.js';

const load = (name: string) => loadConfig(JSON.stringify({
	auth: {issuer: 'https://auth.example.com', clientId: 'test'},
	upstreams: [{name, url: 'https://upstream.example.com/mcp'}],
}));

describe('upstream names', () => {
	test.each(['gmail', 'gmail-2', 'my_server', 'gateway-2'])('accepts %s', (name) => {
		expect(load(name).upstreams[0]!.name).toBe(name);
	});

	// These would make {server}__{tool} names ambiguous, or clash with gateway__auth
	test.each(['gateway', 'my__server', 'server_'])('rejects %s', (name) => {
		expect(() => load(name)).toThrow('upstreams.0.name');
	});
});
