//! ICD-Solana: Open-Source Soulbound KYC/AML Credential Primitive
//!
//! A portable, non-transferable compliance credential on Solana that any
//! RWA, DeFi, DAO, or payments application can use to gate access for
//! KYC/AML-verified wallets without custodying user identity data.
//!
//! Architecture:
//!   - Registry (singleton PDA): tracks admin, pause state, counters.
//!   - Issuer (PDA per authority): issuers registered by admin with a
//!     name + metadata URI. Issuers are the only principals that can
//!     issue credentials.
//!   - Credential (PDA per subject+issuer): non-transferable by construction
//!     (seeds bind to the subject pubkey). Stores KYC level, claim hash,
//!     issued/expiry timestamps, and revocation state.
//!
//! Non-transferability guarantee:
//!   The Credential PDA is seeded by `subject.as_ref()` and `issuer.as_ref()`.
//!   It is not an SPL token; it cannot be moved between wallets. A credential
//!   is valid for exactly one subject pubkey for the life of the account.
//!
//! Verification:
//!   Clients (and gating programs via CPI) read the Credential account and
//!   check: (a) account exists, (b) `revoked == false`, (c) `expires_at`
//!   is 0 or > current unix time, (d) `issuer` is in an accepted issuer set,
//!   (e) `kyc_level` meets the caller's required level.

use anchor_lang::prelude::*;

declare_id!("43CUfB8XYEGWeR92hVmiw5TFP6QyCqNG9aC5mVU4Vtpb");

#[program]
pub mod icd_solana {
    use super::*;

    // ================================================================
    // REGISTRY ADMINISTRATION
    // ================================================================

    /// Initialize the singleton registry. Callable once per deployment.
    pub fn initialize_registry(ctx: Context<InitializeRegistry>) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        registry.admin = ctx.accounts.admin.key();
        registry.paused = false;
        registry.issuer_count = 0;
        registry.credential_count = 0;
        registry.bump = ctx.bumps.registry;

        emit!(RegistryInitialized {
            admin: registry.admin,
        });
        Ok(())
    }

    /// Pause or unpause the registry. While paused, no new credentials can
    /// be issued. Existing credentials remain readable and revocable.
    pub fn set_paused(ctx: Context<AdminOnly>, paused: bool) -> Result<()> {
        ctx.accounts.registry.paused = paused;
        emit!(RegistryPausedChanged { paused });
        Ok(())
    }

    /// Transfer admin authority to a new pubkey.
    pub fn transfer_admin(ctx: Context<AdminOnly>, new_admin: Pubkey) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        let old = registry.admin;
        registry.admin = new_admin;
        emit!(AdminTransferred {
            old_admin: old,
            new_admin,
        });
        Ok(())
    }

    // ================================================================
    // ISSUER MANAGEMENT
    // ================================================================

    /// Register a new credential issuer. Only the registry admin can call
    /// this. The `issuer_authority` becomes the signer required to issue
    /// or revoke credentials under this issuer's account.
    pub fn register_issuer(
        ctx: Context<RegisterIssuer>,
        issuer_authority: Pubkey,
        name: String,
        metadata_uri: String,
    ) -> Result<()> {
        require!(!name.is_empty(), IcdError::NameEmpty);
        require!(name.len() <= Issuer::MAX_NAME_LEN, IcdError::NameTooLong);
        require!(
            metadata_uri.len() <= Issuer::MAX_URI_LEN,
            IcdError::UriTooLong
        );

        let issuer = &mut ctx.accounts.issuer;
        issuer.authority = issuer_authority;
        issuer.name = name;
        issuer.metadata_uri = metadata_uri;
        issuer.active = true;
        issuer.registered_at = Clock::get()?.unix_timestamp;
        issuer.credentials_issued = 0;
        issuer.bump = ctx.bumps.issuer;

        let registry = &mut ctx.accounts.registry;
        registry.issuer_count = registry.issuer_count.saturating_add(1);

        emit!(IssuerRegistered {
            authority: issuer_authority,
            name: issuer.name.clone(),
        });
        Ok(())
    }

    /// Activate or deactivate an issuer. A deactivated issuer cannot issue
    /// new credentials. Existing credentials remain valid until their
    /// issuer revokes them (or they expire), which preserves the
    /// "innocent-until-revoked" property that regulators expect.
    pub fn set_issuer_active(ctx: Context<UpdateIssuer>, active: bool) -> Result<()> {
        let issuer = &mut ctx.accounts.issuer;
        issuer.active = active;
        emit!(IssuerStatusChanged {
            authority: issuer.authority,
            active,
        });
        Ok(())
    }

    // ================================================================
    // CREDENTIAL LIFECYCLE
    // ================================================================

    /// Issue a soulbound credential to a subject.
    ///
    /// - `subject`: the wallet being credentialed. Not required to sign;
    ///   credentials are unilaterally issuable (the subject's acceptance
    ///   is implicit in them using the wallet).
    /// - `kyc_level`: 1 = basic, 2 = enhanced, 3 = institutional.
    /// - `claim_hash`: 32-byte hash of off-chain claim data (e.g. the
    ///   issuer's KYC verification record). On-chain stores only the hash.
    /// - `expires_at`: unix timestamp. Pass 0 for no expiry.
    ///
    /// Non-transferability is enforced by the seed derivation; the
    /// credential account is bound to `subject` for its lifetime.
    pub fn issue_credential(
        ctx: Context<IssueCredential>,
        subject: Pubkey,
        kyc_level: u8,
        claim_hash: [u8; 32],
        expires_at: i64,
    ) -> Result<()> {
        require!(!ctx.accounts.registry.paused, IcdError::RegistryPaused);
        require!(ctx.accounts.issuer.active, IcdError::IssuerInactive);
        require!(
            kyc_level >= 1 && kyc_level <= 3,
            IcdError::InvalidKycLevel
        );

        let now = Clock::get()?.unix_timestamp;
        if expires_at != 0 {
            require!(expires_at > now, IcdError::ExpiryInPast);
        }

        let credential = &mut ctx.accounts.credential;
        credential.subject = subject;
        credential.issuer = ctx.accounts.issuer.authority;
        credential.issued_at = now;
        credential.expires_at = expires_at;
        credential.kyc_level = kyc_level;
        credential.claim_hash = claim_hash;
        credential.revoked = false;
        credential.revoked_at = 0;
        credential.bump = ctx.bumps.credential;

        let issuer = &mut ctx.accounts.issuer;
        issuer.credentials_issued = issuer.credentials_issued.saturating_add(1);

        let registry = &mut ctx.accounts.registry;
        registry.credential_count = registry.credential_count.saturating_add(1);

        emit!(CredentialIssued {
            subject,
            issuer: credential.issuer,
            kyc_level,
            expires_at,
            claim_hash,
        });
        Ok(())
    }

    /// Revoke a credential. Only the issuing issuer can call this.
    /// Revocation is recorded on-chain; the account is retained (not
    /// closed) so that verifiers observe the revocation rather than
    /// account-not-found.
    pub fn revoke_credential(ctx: Context<RevokeCredential>) -> Result<()> {
        let credential = &mut ctx.accounts.credential;
        require!(!credential.revoked, IcdError::AlreadyRevoked);

        credential.revoked = true;
        credential.revoked_at = Clock::get()?.unix_timestamp;

        emit!(CredentialRevoked {
            subject: credential.subject,
            issuer: credential.issuer,
            revoked_at: credential.revoked_at,
        });
        Ok(())
    }

    /// Admin-level revocation. Used when an issuer is compromised or
    /// offline. The admin can revoke any credential in the registry.
    pub fn admin_revoke_credential(ctx: Context<AdminRevokeCredential>) -> Result<()> {
        let credential = &mut ctx.accounts.credential;
        require!(!credential.revoked, IcdError::AlreadyRevoked);

        credential.revoked = true;
        credential.revoked_at = Clock::get()?.unix_timestamp;

        emit!(CredentialRevoked {
            subject: credential.subject,
            issuer: credential.issuer,
            revoked_at: credential.revoked_at,
        });
        Ok(())
    }
}

// ====================================================================
// ACCOUNT CONTEXTS
// ====================================================================

#[derive(Accounts)]
pub struct InitializeRegistry<'info> {
    #[account(
        init,
        payer = admin,
        space = Registry::SIZE,
        seeds = [b"registry"],
        bump
    )]
    pub registry: Account<'info, Registry>,

    #[account(mut)]
    pub admin: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AdminOnly<'info> {
    #[account(
        mut,
        seeds = [b"registry"],
        bump = registry.bump,
        has_one = admin @ IcdError::NotAdmin
    )]
    pub registry: Account<'info, Registry>,

    pub admin: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(issuer_authority: Pubkey)]
pub struct RegisterIssuer<'info> {
    #[account(
        mut,
        seeds = [b"registry"],
        bump = registry.bump,
        has_one = admin @ IcdError::NotAdmin
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        init,
        payer = admin,
        space = Issuer::SIZE,
        seeds = [b"issuer", issuer_authority.as_ref()],
        bump
    )]
    pub issuer: Account<'info, Issuer>,

    #[account(mut)]
    pub admin: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateIssuer<'info> {
    #[account(
        seeds = [b"registry"],
        bump = registry.bump,
        has_one = admin @ IcdError::NotAdmin
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        mut,
        seeds = [b"issuer", issuer.authority.as_ref()],
        bump = issuer.bump
    )]
    pub issuer: Account<'info, Issuer>,

    pub admin: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(subject: Pubkey)]
pub struct IssueCredential<'info> {
    #[account(
        mut,
        seeds = [b"registry"],
        bump = registry.bump,
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        mut,
        seeds = [b"issuer", issuer_authority.key().as_ref()],
        bump = issuer.bump,
    )]
    pub issuer: Account<'info, Issuer>,

    #[account(mut)]
    pub issuer_authority: Signer<'info>,

    #[account(
        init,
        payer = issuer_authority,
        space = Credential::SIZE,
        seeds = [b"credential", subject.as_ref(), issuer_authority.key().as_ref()],
        bump
    )]
    pub credential: Account<'info, Credential>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RevokeCredential<'info> {
    #[account(
        seeds = [b"registry"],
        bump = registry.bump,
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        mut,
        seeds = [
            b"credential",
            credential.subject.as_ref(),
            issuer_authority.key().as_ref(),
        ],
        bump = credential.bump,
        constraint = credential.issuer == issuer_authority.key() @ IcdError::IssuerAuthorityMismatch
    )]
    pub credential: Account<'info, Credential>,

    pub issuer_authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct AdminRevokeCredential<'info> {
    #[account(
        seeds = [b"registry"],
        bump = registry.bump,
        has_one = admin @ IcdError::NotAdmin
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        mut,
        seeds = [
            b"credential",
            credential.subject.as_ref(),
            credential.issuer.as_ref(),
        ],
        bump = credential.bump,
    )]
    pub credential: Account<'info, Credential>,

    pub admin: Signer<'info>,
}

// ====================================================================
// STATE
// ====================================================================

#[account]
pub struct Registry {
    pub admin: Pubkey,
    pub paused: bool,
    pub issuer_count: u64,
    pub credential_count: u64,
    pub bump: u8,
}

impl Registry {
    pub const SIZE: usize = 8  // discriminator
        + 32                    // admin
        + 1                     // paused
        + 8                     // issuer_count
        + 8                     // credential_count
        + 1; // bump
}

#[account]
pub struct Issuer {
    pub authority: Pubkey,
    pub name: String,
    pub metadata_uri: String,
    pub active: bool,
    pub registered_at: i64,
    pub credentials_issued: u64,
    pub bump: u8,
}

impl Issuer {
    pub const MAX_NAME_LEN: usize = 64;
    pub const MAX_URI_LEN: usize = 200;

    pub const SIZE: usize = 8   // discriminator
        + 32                     // authority
        + 4 + Self::MAX_NAME_LEN // name
        + 4 + Self::MAX_URI_LEN  // metadata_uri
        + 1                      // active
        + 8                      // registered_at
        + 8                      // credentials_issued
        + 1; // bump
}

#[account]
pub struct Credential {
    pub subject: Pubkey,
    pub issuer: Pubkey,
    pub issued_at: i64,
    pub expires_at: i64,
    pub kyc_level: u8,
    pub claim_hash: [u8; 32],
    pub revoked: bool,
    pub revoked_at: i64,
    pub bump: u8,
}

impl Credential {
    pub const SIZE: usize = 8   // discriminator
        + 32                     // subject
        + 32                     // issuer
        + 8                      // issued_at
        + 8                      // expires_at
        + 1                      // kyc_level
        + 32                     // claim_hash
        + 1                      // revoked
        + 8                      // revoked_at
        + 1; // bump
}

// ====================================================================
// EVENTS
// ====================================================================

#[event]
pub struct RegistryInitialized {
    pub admin: Pubkey,
}

#[event]
pub struct RegistryPausedChanged {
    pub paused: bool,
}

#[event]
pub struct AdminTransferred {
    pub old_admin: Pubkey,
    pub new_admin: Pubkey,
}

#[event]
pub struct IssuerRegistered {
    pub authority: Pubkey,
    pub name: String,
}

#[event]
pub struct IssuerStatusChanged {
    pub authority: Pubkey,
    pub active: bool,
}

#[event]
pub struct CredentialIssued {
    pub subject: Pubkey,
    pub issuer: Pubkey,
    pub kyc_level: u8,
    pub expires_at: i64,
    pub claim_hash: [u8; 32],
}

#[event]
pub struct CredentialRevoked {
    pub subject: Pubkey,
    pub issuer: Pubkey,
    pub revoked_at: i64,
}

// ====================================================================
// ERRORS
// ====================================================================

#[error_code]
pub enum IcdError {
    #[msg("Caller is not the registry admin.")]
    NotAdmin,
    #[msg("Issuer authority does not match the credential issuer.")]
    IssuerAuthorityMismatch,
    #[msg("The registry is currently paused.")]
    RegistryPaused,
    #[msg("The issuer is not active.")]
    IssuerInactive,
    #[msg("KYC level must be 1 (basic), 2 (enhanced), or 3 (institutional).")]
    InvalidKycLevel,
    #[msg("Expiry timestamp is in the past.")]
    ExpiryInPast,
    #[msg("Credential is already revoked.")]
    AlreadyRevoked,
    #[msg("Issuer name cannot be empty.")]
    NameEmpty,
    #[msg("Issuer name exceeds maximum length (64 chars).")]
    NameTooLong,
    #[msg("Metadata URI exceeds maximum length (200 chars).")]
    UriTooLong,
}
