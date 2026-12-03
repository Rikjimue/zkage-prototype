/*!
 * Copyright (c) 2019-2024 Digital Bazaar, Inc. All rights reserved.
 */
// zkage: use the global WebCrypto (Node 20+ and browsers) so one file serves both.
export const webcrypto = globalThis.crypto;
