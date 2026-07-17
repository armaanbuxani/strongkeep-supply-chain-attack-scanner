import express from "express";

const app = express();
const PORT = Number(process.env.PORT ?? 3008);

app.use(express.json({ limit: "10mb" }));

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

// TODO: implement the /scan endpoint here (or split it across modules as you see fit).

app.listen(PORT, () => {
  console.log(`backend listening on http://localhost:${PORT}`);
});
