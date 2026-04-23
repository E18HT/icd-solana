/**
 * Register a new credential issuer. Admin only.
 *
 * Usage:
 *   ts-node scripts/register-issuer.ts <issuer-keypair.json> "Issuer Name" [metadata-uri]
 *
 * If <issuer-keypair.json> does not exist, a new keypair is generated and
 * written to that path. The issuer authority's public key is registered
 * with the registry; the keypair itself is only needed later for issuing
 * and revoking credentials.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import { deriveRegistryPda, deriveIssuerPda } from "./lib";

function loadOrCreateKeypair(keypairPath: string): Keypair {
  if (fs.existsSync(keypairPath)) {
    const secret = JSON.parse(fs.readFileSync(keypairPath, "utf8"));
    return Keypair.fromSecretKey(new Uint8Array(secret));
  }
  const kp = Keypair.generate();
  fs.writeFileSync(keypairPath, JSON.stringify(Array.from(kp.secretKey)));
  console.log(`Generated new issuer keypair -> ${keypairPath}`);
  return kp;
}

async function main() {
  const [keypairPath, name, metadataUriArg] = process.argv.slice(2);
  if (!keypairPath || !name) {
    console.error(
      "Usage: ts-node scripts/register-issuer.ts <keypair.json> <name> [metadata-uri]"
    );
    process.exit(1);
  }
  const metadataUri = metadataUriArg ?? "";

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const idlPath = path.join(__dirname, "..", "target", "idl", "icd_solana.json");
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl as any, provider);

  const issuerKp = loadOrCreateKeypair(keypairPath);
  const issuerAuthority = issuerKp.publicKey;

  const [registry] = deriveRegistryPda(program.programId);
  const [issuer] = deriveIssuerPda(issuerAuthority, program.programId);

  console.log("Registry:", registry.toBase58());
  console.log("Issuer PDA:", issuer.toBase58());
  console.log("Issuer authority:", issuerAuthority.toBase58());

  const sig = await program.methods
    .registerIssuer(issuerAuthority, name, metadataUri)
    .accounts({
      registry,
      issuer,
      admin: provider.wallet.publicKey,
      systemProgram: SystemProgram.programId,
    })
    .rpc();

  console.log("\nIssuer registered.");
  console.log("Tx:", sig);
  console.log(
    `Explorer: https://explorer.solana.com/tx/${sig}?cluster=devnet`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
