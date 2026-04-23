/**
 * Issue a credential to a subject.
 *
 * Usage:
 *   ts-node scripts/issue.ts \
 *     <issuer-keypair.json> \
 *     <subject-pubkey> \
 *     <kyc-level 1|2|3> \
 *     <claim-string> \
 *     [expires-in-days]
 *
 * Example:
 *   ts-node scripts/issue.ts \
 *     ./.keys/issuer.json \
 *     Hx...subject... \
 *     2 \
 *     "AUS KYC tier 2, passport verified, 2026-04-22" \
 *     365
 */

import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import { Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import {
  deriveRegistryPda,
  deriveIssuerPda,
  deriveCredentialPda,
  claimHashFromString,
  kycLevelLabel,
} from "./lib";

async function main() {
  const [keypairPath, subjectStr, levelStr, claim, daysStr] =
    process.argv.slice(2);
  if (!keypairPath || !subjectStr || !levelStr || !claim) {
    console.error(
      "Usage: ts-node scripts/issue.ts <issuer-kp.json> <subject> <level 1-3> <claim> [expires-days]"
    );
    process.exit(1);
  }

  const kycLevel = parseInt(levelStr, 10);
  if (!Number.isFinite(kycLevel) || kycLevel < 1 || kycLevel > 3) {
    console.error("kyc-level must be 1, 2, or 3.");
    process.exit(1);
  }

  const days = daysStr ? parseInt(daysStr, 10) : 0;
  const expiresAt =
    days > 0 ? Math.floor(Date.now() / 1000) + days * 86400 : 0;

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const idlPath = path.join(__dirname, "..", "target", "idl", "icd_solana.json");
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl as any, provider);

  const issuerSecret = JSON.parse(fs.readFileSync(keypairPath, "utf8"));
  const issuerKp = Keypair.fromSecretKey(new Uint8Array(issuerSecret));
  const subject = new PublicKey(subjectStr);

  const [registry] = deriveRegistryPda(program.programId);
  const [issuerPda] = deriveIssuerPda(issuerKp.publicKey, program.programId);
  const [credential] = deriveCredentialPda(
    subject,
    issuerKp.publicKey,
    program.programId
  );

  const claimHash = claimHashFromString(claim);

  console.log("Issuer authority:", issuerKp.publicKey.toBase58());
  console.log("Subject:", subject.toBase58());
  console.log("Credential PDA:", credential.toBase58());
  console.log("KYC level:", kycLevel, `(${kycLevelLabel(kycLevel)})`);
  console.log("Claim hash:", claimHash.toString("hex"));
  console.log("Expires at:", expiresAt === 0 ? "never" : new Date(expiresAt * 1000).toISOString());

  const sig = await program.methods
    .issueCredential(
      subject,
      kycLevel,
      Array.from(claimHash),
      new BN(expiresAt)
    )
    .accounts({
      registry,
      issuer: issuerPda,
      issuerAuthority: issuerKp.publicKey,
      credential,
      systemProgram: SystemProgram.programId,
    })
    .signers([issuerKp])
    .rpc();

  console.log("\nCredential issued.");
  console.log("Tx:", sig);
  console.log(
    `Explorer: https://explorer.solana.com/tx/${sig}?cluster=devnet`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
