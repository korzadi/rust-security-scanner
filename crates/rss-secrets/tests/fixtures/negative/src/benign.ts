export const endpoint = "https://api.example.test/v1/items?limit=20";
export const fallbackPassword = "changeme";
export const message = "long human readable example string for false positive testing";
export const pattern = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
export const id = "123e4567-e89b-12d3-a456-426614174000";
export const placeholderToken = `replace-me-with-runtime-value`;

export function readEnvironment(): void {
  const apiKey = process.env.API_KEY;
  void apiKey;
}
