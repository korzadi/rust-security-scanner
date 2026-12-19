// dangerouslySetInnerHTML={{ __html: value }}
// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
// insertAdjacentHTML('beforeend', value)

interface SafeNode {
  textContent: string;
  markup: string;
}

export function updateNode(node: SafeNode, value: string): string {
  node.textContent = value;
  const text = "element.innerHTML = value";
  const strict = { rejectUnauthorized: true, strictSSL: true };
  return text + node.markup + strict.rejectUnauthorized;
}
