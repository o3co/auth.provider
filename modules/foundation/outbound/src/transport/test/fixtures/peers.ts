// The destinations and the proxy on a thread of their own, so they answer while the app's thread is
// held: started as a worker, it posts the ports they listen on.
import { createServer as createPlainServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { type AddressInfo, connect, type Server, type Socket } from "node:net";
import { createServer as createTlsServer } from "node:tls";
import { parentPort } from "node:worker_threads";
import { destination } from "../../../../test/fixtures/certificates.ts";

const listening = async (server: Server) => {
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
	return (server.address() as AddressInfo).port;
};

const api = await listening(
	createHttpsServer({ ...destination, minVersion: "TLSv1.3" }, (req, res) => {
		if (req.url === "/switch")
			req.socket.write(
				"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
			);
		else res.end("{}");
	}),
);
// A destination that answers in full and keeps its side of the connection open.
const open = await listening(
	createTlsServer({ ...destination, allowHalfOpen: true }, (socket) => {
		socket.on("error", () => {});
		socket.once("data", () => socket.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"));
	}),
);
const proxy = createPlainServer();
proxy.on("connect", (req, client: Socket) => {
	const upstream = connect(Number(new URL(`http://${req.url}`).port), "127.0.0.1", () => {
		client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
		client.pipe(upstream);
		upstream.pipe(client);
	});
	for (const end of [client, upstream]) end.on("error", () => {});
});
parentPort?.postMessage({ api, open, proxy: await listening(proxy) });
