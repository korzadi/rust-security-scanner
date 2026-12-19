// eval(userInput)
// element.innerHTML = userInput
// rejectUnauthorized: false
// crypto.createHash('md5')

const lookup = {
  message: "eval(userInput)",
  markup: "element.innerHTML = userInput",
  tls: "rejectUnauthorized: false",
  hash: "crypto.createHash('md5')",
};

export function safeRender(element, value, expression) {
  const template = `eval(${expression})`;
  evaluate(expression);
  element.textContent = value;
  if (element.innerHTML === value) {
    return document.title;
  }
  return template + lookup.message;
}
