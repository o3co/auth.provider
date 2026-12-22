// The helper of one TLS connection: it makes the connection over the socket it is handed, and
// carries its bytes to and from its parent. It ends itself when its parent is gone.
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
process.on("disconnect", () => process.exit(0));
process.on("message", (message, socket) => {
	if (message.take) {
		taken = socket;
		say({ taken: true });
	} else if (message.open) {
		// Closed by its peer before it could be handed on.
		if (!taken) return say({ failed: { code: "ECONNRESET", message: "no socket" } });
		stream = connect({ ...message.open, socket: taken });
		// One chunk on its way at a time, so a parent that reads slowly never fills this heap.
		stream.on("data", (chunk) => {
			stream.pause();
			say({ data: chunk.toString("base64") }, () => stream.resume());
		});
		stream.on("end", () => say({ end: true }));
		stream.on("error", ({ code, message: text }) => say({ failed: { code, message: text } }));
		stream.on("close", () => say({ closed: true }));
	} else if (typeof message.data === "string") stream?.write(Buffer.from(message.data, "base64"));
	else if (message.end) stream?.end();
});
say({ ready: true });
