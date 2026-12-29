const { createApp } = require("./app");

const PORT = Number(process.env.PORT || 3000);
const app = createApp();

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Attendance API running at http://0.0.0.0:${PORT}`);
});