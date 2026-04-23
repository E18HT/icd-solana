/**
 * Verify a credential off-chain (read-only).
 *
 * Usage:
 *   ts-node scripts/verify.ts <subject-pubkey> <issuer-authority-pubkey> [min-kyc-level]
 *
 * Demonstrates the verification logic that a gating application (or a
 * CPI-invoking program) would execute: fetch credential, check revocation,
 * expiry, KYC level, and issuer acceptance.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { PublicKey } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import {
  deriveCredentialPda,
  verifyCredential,
  kycLevelLabel,
  CredentialView,
} from "./lib";

async function main() {
  const [subjectStr, issuerStr, minLevelStr] = process.argv.slice(2);
  if (!subjectStr || !issuerStr) {
    console.error(
      "Usage: ts-node scripts/verify.ts <subject> <issuer-authority> [min-kyc-level]"
    );
    process.exit(1);
  }

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const idlPath = path.join(__dirname, "..", "target", "idl", "icd_solana.json");
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new Program(idl as any, provider);

  const subject = new PublicKey(subjectStr);
  const issuerAuthority = new PublicKey(issuerStr);
  const minKycLevel = minLevelStr ? parseInt(minLevelStr, 10) : undefined;

  const [credentialPda] = deriveCredentialPda(
    subject,
    issuerAuthority,
    program.programId
  );

  console.log("Credential PDA:", credentialPda.toBase58());

  let credential: CredentialView | null = null;
  try {
    const raw = await (program.account as any).credential.fetch(credentialPda);
    credential = {
      subject: raw.subject,
      issuer: raw.issuer,
      issuedAt: raw.issuedAt.toNumber(),
      expiresAt: raw.expiresAt.toNumber(),
      kycLevel: raw.kycLevel,
      claimHash: raw.claimHash,
      revoked: raw.revoked,
      revokedAt: raw.revokedAt.toNumber(),
    };
  } catch (_) {
    credential = null;
  }

  const result = verifyCredential(credential, {
    minKycLevel,
    acceptedIssuers: [issuerAuthority],
  });

  console.log("\n=== Verification result ===");
  console.log("Valid:", result.valid);
  if (result.reason) console.log("Reason:", result.reason);

  if (result.credential) {
    const c = result.credential;
    console.log("\n=== Credential ===");
    console.log("  subject:     ", c.subject.toBase58());
    console.log("  issuer:      ", c.issuer.toBase58());
    console.log(
      "  issued_at:   ",
      new Date(c.issuedAt * 1000).toISOString()
    );
    console.log(
      "  expires_at:  ",
      c.expiresAt === 0
        ? "never"
        : new Date(c.expiresAt * 1000).toISOString()
    );
    console.log(
      "  kyc_level:   ",
      c.kycLevel,
      `(${kycLevelLabel(c.kycLevel)})`
    );
    console.log(
      "  claim_hash:  ",
      Buffer.from(c.claimHash).toString("hex")
    );
    console.log("  revoked:     ", c.revoked);
    if (c.revoked) {
      console.log(
        "  revoked_at:  ",
        new Date(c.revokedAt * 1000).toISOString()
      );
    }
  }

  process.exit(result.valid ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
