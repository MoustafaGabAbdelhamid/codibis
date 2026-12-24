// Names that sound like secrets, but hold labels, types or placeholders.
const messages = {
  password: "Wrong password",
  token: "Your session has ended",
  passwordHint: "At least 12 characters",
};

const schema = { password: "string", token: "string" };
const TOKEN_HEADER = "X-Shop-Token";
const password = "<your password>";
const passwordInput = document.querySelector("#password");
const apiKey = process.env.API_KEY ?? "";

if (passwordInput.type === "password") {
  passwordInput.type = "text";
}

export { messages, schema, TOKEN_HEADER, password, apiKey };
