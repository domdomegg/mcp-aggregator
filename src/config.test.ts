import {describe, expect, test} from 'vitest';
import {loadConfig} from './config.js';

const load = (name: string) => loadConfig(JSON.stringify({
	auth: {issuer: 'https://auth.example.com', clientId: 'test'},
	upstreams: [{name, url: 'https://upstream.example.com/mcp'}],
}));

describe('upstream names', () => {
	test.each(['gmail', 'gmail-2', 'my_server', 'gateway'])('accepts %s', (name) => {
		expect(load(name).upstreams[0]!.name).toBe(name);
	});

	// Tools are named {server}__{tool}, split at the first __, so calls to these would be routed to the wrong server
	test.each(['my__server', 'server_'])('rejects %s', (name) => {
		expect(() => load(name)).toThrow('upstreams.0.name');
	});
});
