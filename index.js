const express = require("express");
const bodyParser = require("body-parser");
const crypto = require("crypto");
const { parseStringPromise } = require("xml2js");

const app = express();
const PORT = 3200;

app.use(bodyParser.json());

app.post("/check-password-hash", async (req, res) => {
  const { hex } = req.body;

  if (!hex) {
    return res.status(400).json({ json: 'Missing "hex" in request body' });
  }

  try {
    //Mocked data because the URLs give me 502 response
    const saltXML = `<testdata><salt>123456</salt></testdata>`;
    const passwordJson = { value: "pwd" };

    const parsedSalt = await parseStringPromise(saltXML);
    const salt = parsedSalt?.testdata?.salt?.[0];

    if (!salt) {
      return res.status(400).json({ error: "Failed to parse salt" });
    }

    const password = passwordJson.value;

    if (!password) {
      return res.status(400).json({ error: "Password missing" });
    }

    const combined = password + salt;

    const hash = crypto.createHash("sha256").update(combined).digest("hex");

    if (hash === hex) {
      return res.status(204).send();
    } else {
      return res.status(401).json({ error: "Unauthorized" });
    }
  } catch {
    res.status(500).json({ text: "Internal Server Error" });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
