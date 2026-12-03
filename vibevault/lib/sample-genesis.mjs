/**
 * Reference Genesis Bitcoin Ordinals dataset for VibeVault tests and live EVM demo.
 * All inscription IDs, numbers, and traits come from the real OrdVibeHQ Vibe Coders: Genesis collection.
 */

export const PARENT_INSCRIPTION_NUMBER = 126739508;
export const PARENT_INSCRIPTION_ID =
  'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';
export const CUSTODY_VAULT_BTC_ADDRESS =
  'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6';

export const SUPPORTED_CHAINS = [
  {
    id: 'base',
    name: 'Base Mainnet',
    shortName: 'BASE',
    chainId: 8453,
    layer: 'OP Stack L2',
    rpcExample: 'https://mainnet.base.org',
    explorerUrl: 'https://basescan.org',
    openseaSlug: 'base',
  },
  {
    id: 'robinhood',
    name: 'Robinhood Chain Mainnet',
    shortName: 'ROBINHOOD CHAIN',
    chainId: 4663,
    layer: 'Arbitrum Orbit L2',
    rpcExample: 'https://rpc.robinhoodchain.com',
    explorerUrl: 'https://explorer.robinhoodchain.com',
    openseaSlug: 'robinhood-chain',
  },
  {
    id: 'ethereum',
    name: 'Ethereum Mainnet',
    shortName: 'ETH MAINNET',
    chainId: 1,
    layer: 'Ethereum L1',
    rpcExample: 'https://eth.llamarpc.com',
    explorerUrl: 'https://etherscan.io',
    openseaSlug: 'ethereum',
  },
];

export const SAMPLE_GENESIS_ITEMS = [
  {
    tokenId: 1,
    coderNumber: 1263,
    name: 'Vibe Coder #1263',
    tier: 'Genesis Mythic (Rank #1)',
    inscriptionNumber: 126974044,
    inscriptionId:
      'b399bc06d26f1e6ec3e15e93f3f1b5d6b61ba8e5db87ec423d897a0db0fbf2e9i17',
    previewImage:
      'https://render.ord.net/v11/snapshots/b399bc06d26f1e6ec3e15e93f3f1b5d6b61ba8e5db87ec423d897a0db0fbf2e9i17/512.webp',
    vout: 17,
    valueSats: 546,
    traits: {
      background: 'Halving II',
      category: 'Beast',
      head: 'Ankylosaurus',
      hoodie: 'First Block',
      rarityRank: 1,
    },
  },
  {
    tokenId: 2,
    coderNumber: 141,
    name: 'Vibe Coder #141',
    tier: 'Genesis Legendary (Rank #2)',
    inscriptionNumber: 126974414,
    inscriptionId:
      'f827f9978e0c9a1186dd3abb3e96403dbfbcc491a11504ac789c89ac6c33894fi4',
    previewImage:
      'https://render.ord.net/v11/snapshots/f827f9978e0c9a1186dd3abb3e96403dbfbcc491a11504ac789c89ac6c33894fi4/512.webp',
    vout: 4,
    valueSats: 546,
    traits: {
      background: 'Cursed Inscriptions',
      category: 'Coder',
      head: 'Rlhf Trainer',
      hoodie: 'Ship It Text Patch',
      rarityRank: 2,
    },
  },
  {
    tokenId: 3,
    coderNumber: 194,
    name: 'Vibe Coder #194',
    tier: 'Genesis Legendary (Rank #4)',
    inscriptionNumber: 126958780,
    inscriptionId:
      '22ab4102a9281875369edc7ac1c38e1cff6f1b9ac7675469d76a4272d29ea2b0i13',
    previewImage:
      'https://render.ord.net/v11/snapshots/22ab4102a9281875369edc7ac1c38e1cff6f1b9ac7675469d76a4272d29ea2b0i13/512.webp',
    vout: 13,
    valueSats: 546,
    traits: {
      background: 'Solid Classic Brown',
      category: 'Bitcoin',
      head: 'Bitcoin B',
      hoodie: 'Few Understand',
      rarityRank: 4,
    },
  },
  {
    tokenId: 4,
    coderNumber: 525,
    name: 'Vibe Coder #525',
    tier: 'Genesis Rare (Rank #6)',
    inscriptionNumber: 126974075,
    inscriptionId:
      '2252689d144663fe987f1ff0f1029b451a57e67c320e16bab0f6666d9a7e67fdi11',
    previewImage:
      'https://render.ord.net/v11/snapshots/2252689d144663fe987f1ff0f1029b451a57e67c320e16bab0f6666d9a7e67fdi11/512.webp',
    vout: 11,
    valueSats: 546,
    traits: {
      background: 'Vibe Code',
      category: 'Robot',
      head: 'Final Boss',
      hoodie: 'REKT Survivor',
      rarityRank: 6,
    },
  },
  {
    tokenId: 5,
    coderNumber: 352,
    name: 'Vibe Coder #352',
    tier: 'Genesis Rare (Rank #11)',
    inscriptionNumber: 126974081,
    inscriptionId:
      '2252689d144663fe987f1ff0f1029b451a57e67c320e16bab0f6666d9a7e67fdi17',
    previewImage:
      'https://render.ord.net/v11/snapshots/2252689d144663fe987f1ff0f1029b451a57e67c320e16bab0f6666d9a7e67fdi17/512.webp',
    vout: 17,
    valueSats: 546,
    traits: {
      background: 'Collage Bear',
      category: 'Beast',
      head: 'Shark',
      hoodie: 'Seed Phrase Panic',
      rarityRank: 11,
    },
  },
  {
    tokenId: 6,
    coderNumber: 20,
    name: 'Vibe Coder #20',
    tier: 'Genesis Wave 01',
    inscriptionNumber: 126972448,
    inscriptionId:
      'fcf4f92827dcc6608e9989edcffdae3c0d815b7aad9fa9f4a0f074c78308d1bbi24',
    previewImage:
      'https://render.ord.net/v11/snapshots/fcf4f92827dcc6608e9989edcffdae3c0d815b7aad9fa9f4a0f074c78308d1bbi24/512.webp',
    vout: 24,
    valueSats: 546,
    traits: {
      background: 'Solid Classic Brown',
      category: 'Demon',
      head: 'WAGMI',
      hoodie: 'Ship It Split Patch',
      rarityRank: 59,
    },
  },
];
