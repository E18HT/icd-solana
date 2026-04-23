/**
 * Initialize the ICD-Solana registry. Run once after program deployment.
 *
 * Usage:
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
 *   ANCHOR_WALLET=~/.config/solana/id.json \
 *   ts-node scripts/initialize.ts
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { Connection, PublicKey, SystemProgram } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import { deriveRegistryPda, ICD_PROGRAM_ID } from "./lib";

async function main() {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const idlPath = path.join(__dirname, "..", "target", "idl", "icd_solana.json");
  if (!fs.existsSync(idlPath)) {
    console.error(`IDL not found at ${idlPath}. Run 'anchor build' first.`);
    process.exit(1);
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl as any, provider);

  const [registry] = deriveRegistryPda(program.programId);
  console.log("Registry PDA:", registry.toBase58());
  console.log("Admin:", provider.wallet.publicKey.toBase58());

  // Check if already initialized
  try {
    const existing = await (program.account as any).registry.fetch(registry);
    console.log("\nRegistry already initialized:");
    console.log("  admin:", existing.admin.toBase58());
    console.log("  paused:", existing.paused);
    console.log("  issuer_count:", existing.issuerCount.toString());
    console.log("  credential_count:", existing.credentialCount.toString());
    return;
  } catch (_) {
    // not initialized, proceed
  }

  const sig = await program.methods
    .initializeRegistry()
    .accounts({
      registry,
      admin: provider.wallet.publicKey,
      systemProgram: SystemProgram.programId,
    })
    .rpc();

  console.log("\nRegistry initialized.");
  console.log("Tx:", sig);
  console.log(
    `Explorer: https://explorer.solana.com/tx/${sig}?cluster=devnet`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
