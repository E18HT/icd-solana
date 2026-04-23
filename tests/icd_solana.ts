/**
 * ICD-Solana integration tests.
 *
 * Exercises the full lifecycle:
 *   initialize -> register issuer -> issue credential -> verify ->
 *   revoke -> re-verify (should fail) -> negative authorization tests.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import { Keypair, PublicKey, SystemProgram, LAMPORTS_PER_SOL } from "@solana/web3.js";
import { assert, expect } from "chai";
import * as crypto from "crypto";

describe("icd_solana", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const program = anchor.workspace.IcdSolana as Program<any>;
  const admin = (provider.wallet as anchor.Wallet).payer;

  // Test actors
  const issuerKp = Keypair.generate();
  const subject = Keypair.generate();
  const otherSubject = Keypair.generate();
  const attacker = Keypair.generate();

  // PDAs (filled in before)
  let registry: PublicKey;
  let issuerPda: PublicKey;
  let credential: PublicKey;
  let otherCredential: PublicKey;

  const claimHash = Array.from(
    crypto.createHash("sha256").update("test-claim-doc").digest()
  );

  before(async () => {
    [registry] = PublicKey.findProgramAddressSync(
      [Buffer.from("registry")],
      program.programId
    );
    [issuerPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("issuer"), issuerKp.publicKey.toBuffer()],
      program.programId
    );
    [credential] = PublicKey.findProgramAddressSync(
      [
        Buffer.from("credential"),
        subject.publicKey.toBuffer(),
        issuerKp.publicKey.toBuffer(),
      ],
      program.programId
    );
    [otherCredential] = PublicKey.findProgramAddressSync(
      [
        Buffer.from("credential"),
        otherSubject.publicKey.toBuffer(),
        issuerKp.publicKey.toBuffer(),
      ],
      program.programId
    );

    // Fund the issuer so it can pay for credential account rent.
    const airdrop1 = await provider.connection.requestAirdrop(
      issuerKp.publicKey,
      2 * LAMPORTS_PER_SOL
    );
    await provider.connection.confirmTransaction(airdrop1, "confirmed");

    const airdrop2 = await provider.connection.requestAirdrop(
      attacker.publicKey,
      1 * LAMPORTS_PER_SOL
    );
    await provider.connection.confirmTransaction(airdrop2, "confirmed");
  });

  it("initializes the registry", async () => {
    // Registry may already exist from a prior run; skip if so.
    const info = await provider.connection.getAccountInfo(registry);
    if (info) {
      console.log("    (registry already initialized, skipping)");
      return;
    }

    await program.methods
      .initializeRegistry()
      .accounts({
        registry,
        admin: admin.publicKey,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    const reg = await (program.account as any).registry.fetch(registry);
    assert.isTrue(reg.admin.equals(admin.publicKey));
    assert.isFalse(reg.paused);
  });

  it("registers an issuer", async () => {
    await program.methods
      .registerIssuer(
        issuerKp.publicKey,
        "Demo KYC Provider",
        "https://example.com/issuer-metadata.json"
      )
      .accounts({
        registry,
        issuer: issuerPda,
        admin: admin.publicKey,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    const iss = await (program.account as any).issuer.fetch(issuerPda);
    assert.isTrue(iss.authority.equals(issuerKp.publicKey));
    assert.equal(iss.name, "Demo KYC Provider");
    assert.isTrue(iss.active);
  });

  it("rejects issuer registration by non-admin", async () => {
    const badIssuer = Keypair.generate();
    const [badIssuerPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("issuer"), badIssuer.publicKey.toBuffer()],
      program.programId
    );
    try {
      await program.methods
        .registerIssuer(badIssuer.publicKey, "Fake", "")
        .accounts({
          registry,
          issuer: badIssuerPda,
          admin: attacker.publicKey,
          systemProgram: SystemProgram.programId,
        })
        .signers([attacker])
        .rpc();
      assert.fail("should have rejected non-admin");
    } catch (e: any) {
      expect(e.toString()).to.match(/NotAdmin|has_one/);
    }
  });

  it("issues a credential", async () => {
    const expiresAt = Math.floor(Date.now() / 1000) + 365 * 86400;

    await program.methods
      .issueCredential(subject.publicKey, 2, claimHash, new BN(expiresAt))
      .accounts({
        registry,
        issuer: issuerPda,
        issuerAuthority: issuerKp.publicKey,
        credential,
        systemProgram: SystemProgram.programId,
      })
      .signers([issuerKp])
      .rpc();

    const cred = await (program.account as any).credential.fetch(credential);
    assert.isTrue(cred.subject.equals(subject.publicKey));
    assert.isTrue(cred.issuer.equals(issuerKp.publicKey));
    assert.equal(cred.kycLevel, 2);
    assert.isFalse(cred.revoked);
    assert.equal(cred.expiresAt.toNumber(), expiresAt);
  });

  it("rejects issuance by a non-registered issuer authority", async () => {
    const fakeIssuer = Keypair.generate();
    const airdrop = await provider.connection.requestAirdrop(
      fakeIssuer.publicKey,
      LAMPORTS_PER_SOL
    );
    await provider.connection.confirmTransaction(airdrop, "confirmed");

    const [fakeIssuerPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("issuer"), fakeIssuer.publicKey.toBuffer()],
      program.programId
    );
    const [fakeCred] = PublicKey.findProgramAddressSync(
      [
        Buffer.from("credential"),
        otherSubject.publicKey.toBuffer(),
        fakeIssuer.publicKey.toBuffer(),
      ],
      program.programId
    );

    try {
      await program.methods
        .issueCredential(otherSubject.publicKey, 1, claimHash, new BN(0))
        .accounts({
          registry,
          issuer: fakeIssuerPda,
          issuerAuthority: fakeIssuer.publicKey,
          credential: fakeCred,
          systemProgram: SystemProgram.programId,
        })
        .signers([fakeIssuer])
        .rpc();
      assert.fail("should have rejected unregistered issuer");
    } catch (e: any) {
      // Issuer PDA doesn't exist -> AccountNotInitialized or similar.
      expect(e.toString()).to.match(/AccountNotInitialized|not been initialized|seeds constraint/i);
    }
  });

  it("rejects invalid KYC levels", async () => {
    const [cred] = PublicKey.findProgramAddressSync(
      [
        Buffer.from("credential"),
        otherSubject.publicKey.toBuffer(),
        issuerKp.publicKey.toBuffer(),
      ],
      program.programId
    );
    try {
      await program.methods
        .issueCredential(otherSubject.publicKey, 5, claimHash, new BN(0))
        .accounts({
          registry,
          issuer: issuerPda,
          issuerAuthority: issuerKp.publicKey,
          credential: cred,
          systemProgram: SystemProgram.programId,
        })
        .signers([issuerKp])
        .rpc();
      assert.fail("should have rejected invalid KYC level");
    } catch (e: any) {
      expect(e.toString()).to.match(/InvalidKycLevel/);
    }
  });

  it("revokes a credential (issuer)", async () => {
    await program.methods
      .revokeCredential()
      .accounts({
        registry,
        credential,
        issuerAuthority: issuerKp.publicKey,
      })
      .signers([issuerKp])
      .rpc();

    const cred = await (program.account as any).credential.fetch(credential);
    assert.isTrue(cred.revoked);
    assert.isAbove(cred.revokedAt.toNumber(), 0);
  });

  it("rejects double-revocation", async () => {
    try {
      await program.methods
        .revokeCredential()
        .accounts({
          registry,
          credential,
          issuerAuthority: issuerKp.publicKey,
        })
        .signers([issuerKp])
        .rpc();
      assert.fail("should have rejected double revocation");
    } catch (e: any) {
      expect(e.toString()).to.match(/AlreadyRevoked/);
    }
  });

  it("rejects revocation by a non-issuer signer", async () => {
    // Issue a fresh credential to revoke with the wrong key.
    await program.methods
      .issueCredential(
        otherSubject.publicKey,
        1,
        claimHash,
        new BN(0)
      )
      .accounts({
        registry,
        issuer: issuerPda,
        issuerAuthority: issuerKp.publicKey,
        credential: otherCredential,
        systemProgram: SystemProgram.programId,
      })
      .signers([issuerKp])
      .rpc();

    try {
      await program.methods
        .revokeCredential()
        .accounts({
          registry,
          credential: otherCredential,
          issuerAuthority: attacker.publicKey,
        })
        .signers([attacker])
        .rpc();
      assert.fail("should have rejected non-issuer revocation");
    } catch (e: any) {
      expect(e.toString()).to.match(
        /IssuerAuthorityMismatch|seeds constraint|ConstraintSeeds/
      );
    }
  });

  it("pauses the registry and blocks new issuance", async () => {
    await program.methods
      .setPaused(true)
      .accounts({ registry, admin: admin.publicKey })
      .rpc();

    const thirdSubject = Keypair.generate();
    const [thirdCred] = PublicKey.findProgramAddressSync(
      [
        Buffer.from("credential"),
        thirdSubject.publicKey.toBuffer(),
        issuerKp.publicKey.toBuffer(),
      ],
      program.programId
    );

    try {
      await program.methods
        .issueCredential(thirdSubject.publicKey, 1, claimHash, new BN(0))
        .accounts({
          registry,
          issuer: issuerPda,
          issuerAuthority: issuerKp.publicKey,
          credential: thirdCred,
          systemProgram: SystemProgram.programId,
        })
        .signers([issuerKp])
        .rpc();
      assert.fail("should have rejected issuance while paused");
    } catch (e: any) {
      expect(e.toString()).to.match(/RegistryPaused/);
    }

    // unpause for cleanup
    await program.methods
      .setPaused(false)
      .accounts({ registry, admin: admin.publicKey })
      .rpc();
  });
});
