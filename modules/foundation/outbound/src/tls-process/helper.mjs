// The helper of one TLS connection: it makes the connection over the socket it is handed, and
// carries its bytes to and from its parent, reading the peer's only once the parent has written. It ends itself when its parent is gone.
import { connect } from "node:tls";

let taken;
let stream;
const say = (message, sent) => {
	try {
		// A refused send is the parent gone, as its disconnect is.
		process.send?.(message, (error) => (error ? process.exit(0) : sent?.()));
	} catch {
		process.exit(0);
	}
};
/** The peer's chain, as `peerChainOf` reads it; none past `most` bytes or unread, neither a failure of the connection. */
const chainWithin = (most) => {
	const chain = [];
	const seen = new Set();
	let bytes = 0;
	try {
		let cert = stream.getPeerCertificate(true);
		while (cert?.raw && !seen.has(cert.fingerprint256)) {
			seen.add(cert.fingerprint256);
			bytes += cert.raw.length;
			if (bytes > most) return {};
			chain.push(cert.raw.toString("base64"));
			cert = cert.issuerCertificate;
		}
	} catch {
		return {};
	}
	return { chain };
};
let reading = false;
/** From here on, one chunk on its way at a time, so a parent that reads slowly never fills this heap. */
const read = () => {
	if (reading || !stream) return;
	reading = true;
	stream.on("data", (chunk) => {
		stream.pause();
		say({ data: chunk.toString("base64") }, () => stream.resume());
	});
};
const failed = ({ code, message: text }) => say({ failed: { code, message: text } });
process.on("disconnect", () => process.exit(0));
process.on("message", (message, socket) => {
	if (message.take) {
		taken = socket;
		// The peer may drop it before the connection is opened.
		taken?.on("error", failed);
		taken?.on("end", () => failed({ code: "ECONNRESET", message: "closed by the peer" }));
		say({ taken: true });
	} else if (message.open) {
		if (!taken) return failed({ code: "ECONNRESET", message: "no socket" });
		// An end already come is told by reading; the connection would never hear of it.
		if (taken.readableLength === 0) taken.read(0);
		stream = connect({ ...message.open, socket: taken });
		// The first handshake alone: a later one is not the parent's to hear of.
		stream.once("secureConnect", () =>
			say({ secure: message.chain === undefined ? {} : chainWithin(message.chain) }),
		);
		stream.on("end", () => say({ end: true }));
		stream.on("error", failed);
		stream.on("close", () => say({ closed: true }));
	} else if (typeof message.data === "string") {
		stream?.write(Buffer.from(message.data, "base64"));
		read();
	} else if (message.end) {
		stream?.end();
		read();
	}
});
say({ ready: true });
