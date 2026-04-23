/**
 * ICD-Solana shared client library.
 *
 * PDA derivation helpers, credential verification logic, and a
 * framework-agnostic wrapper around the Anchor program. Used by
 * both the Node scripts and the browser gate-demo.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program, AnchorProvider, BN } from "@coral-xyz/anchor";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  Commitment,
} from "@solana/web3.js";

// Replace after `anchor keys sync` with the real program ID.
export const ICD_PROGRAM_ID = new PublicKey(
  "43CUfB8XYEGWeR92hVmiw5TFP6QyCqNG9aC5mVU4Vtpb"
);

export const REGISTRY_SEED = Buffer.from("registry");
export const ISSUER_SEED = Buffer.from("issuer");
export const CREDENTIAL_SEED = Buffer.from("credential");

// --------------------------------------------------------------------
// PDA derivation
// --------------------------------------------------------------------

export function deriveRegistryPda(
  programId: PublicKey = ICD_PROGRAM_ID
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([REGISTRY_SEED], programId);
}

export function deriveIssuerPda(
  authority: PublicKey,
  programId: PublicKey = ICD_PROGRAM_ID
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [ISSUER_SEED, authority.toBuffer()],
    programId
  );
}

export function deriveCredentialPda(
  subject: PublicKey,
  issuerAuthority: PublicKey,
  programId: PublicKey = ICD_PROGRAM_ID
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [CREDENTIAL_SEED, subject.toBuffer(), issuerAuthority.toBuffer()],
    programId
  );
}

// --------------------------------------------------------------------
// KYC level helpers
// --------------------------------------------------------------------

export enum KycLevel {
  Basic = 1,
  Enhanced = 2,
  Institutional = 3,
}

export function kycLevelLabel(level: number): string {
  switch (level) {
    case 1:
      return "Basic";
    case 2:
      return "Enhanced";
    case 3:
      return "Institutional";
    default:
      return `Unknown (${level})`;
  }
}

// --------------------------------------------------------------------
// Verification
// --------------------------------------------------------------------

export interface CredentialView {
  subject: PublicKey;
  issuer: PublicKey;
  issuedAt: number;
  expiresAt: number;
  kycLevel: number;
  claimHash: number[];
  revoked: boolean;
  revokedAt: number;
}

export interface VerificationResult {
  valid: boolean;
  reason?: string;
  credential?: CredentialView;
}

export interface VerificationRequirements {
  minKycLevel?: number;
  acceptedIssuers?: PublicKey[];
  now?: number; // unix seconds, defaults to Date.now()/1000
}

/**
 * Verify a credential against a set of requirements.
 *
 * This is pure — no on-chain calls — so gating programs can mirror
 * the same logic via CPI.
 */
export function verifyCredential(
  credential: CredentialView | null,
  requirements: VerificationRequirements = {}
): VerificationResult {
  if (!credential) {
    return { valid: false, reason: "Credential account does not exist" };
  }

  if (credential.revoked) {
    return {
      valid: false,
      reason: `Revoked at unix ${credential.revokedAt}`,
      credential,
    };
  }

  const now = requirements.now ?? Math.floor(Date.now() / 1000);
  if (credential.expiresAt !== 0 && credential.expiresAt <= now) {
    return {
      valid: false,
      reason: `Expired at unix ${credential.expiresAt}`,
      credential,
    };
  }

  if (
    requirements.minKycLevel !== undefined &&
    credential.kycLevel < requirements.minKycLevel
  ) {
    return {
      valid: false,
      reason: `KYC level ${credential.kycLevel} below required ${requirements.minKycLevel}`,
      credential,
    };
  }

  if (
    requirements.acceptedIssuers &&
    !requirements.acceptedIssuers.some((i) => i.equals(credential.issuer))
  ) {
    return {
      valid: false,
      reason: "Issuer not in accepted set",
      credential,
    };
  }

  return { valid: true, credential };
}

// --------------------------------------------------------------------
// Provider helpers
// --------------------------------------------------------------------

export function loadProvider(
  connection: Connection,
  wallet: anchor.Wallet,
  commitment: Commitment = "confirmed"
): AnchorProvider {
  return new AnchorProvider(connection, wallet, {
    commitment,
    preflightCommitment: commitment,
  });
}

export function claimHashFromString(s: string): Buffer {
  // For demo purposes only: a real issuer would hash the structured
  // claim document (JSON-LD or similar) using SHA-256 deterministically.
  const crypto = require("crypto");
  return crypto.createHash("sha256").update(s).digest();
}
