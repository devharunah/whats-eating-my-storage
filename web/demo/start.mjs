import { createServer } from "vite";

process.env.DEMO = "1";
const server = await createServer();
await server.listen();
server.printUrls();
