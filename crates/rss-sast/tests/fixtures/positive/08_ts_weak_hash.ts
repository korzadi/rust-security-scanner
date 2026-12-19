export function legacyDigest(data: string, crypto: any) {
  return crypto.createHash('md5').update(data).digest('hex');
}
