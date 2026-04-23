/**
 * Revoke a credential. Must be called by the issuing issuer's authority.
 *
 * Usage:
 *   ts-node scripts/revoke.ts <issuer-keypair.json> <subject-pubkey>
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { Keypair, PublicKey } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import { deriveRegistryPda, deriveCredentialPda } from "./lib";

async function main() {
  const [keypairPath, subjectStr] = process.argv.slice(2);
  if (!keypairPath || !subjectStr) {
    console.error(
      "Usage: ts-node scripts/revoke.ts <issuer-kp.json> <subject-pubkey>"
    );
    process.exit(1);
  }

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const idlPath = path.join(__dirname, "..", "target", "idl", "icd_solana.json");
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl as any, provider);

  const issuerSecret = JSON.parse(fs.readFileSync(keypairPath, "utf8"));
  const issuerKp = Keypair.fromSecretKey(new Uint8Array(issuerSecret));
  const subject = new PublicKey(subjectStr);

  const [registry] = deriveRegistryPda(program.programId);
  const [credential] = deriveCredentialPda(
    subject,
    issuerKp.publicKey,
    program.programId
  );

  console.log("Credential PDA:", credential.toBase58());
  console.log("Revoking with issuer authority:", issuerKp.publicKey.toBase58());

  const sig = await program.methods
    .revokeCredential()
    .accounts({
      registry,
      credential,
      issuerAuthority: issuerKp.publicKey,
    })
    .signers([issuerKp])
    .rpc();

  console.log("\nCredential revoked.");
  console.log("Tx:", sig);
  console.log(
    `Explorer: https://explorer.solana.com/tx/${sig}?cluster=devnet`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
