//! What an administrator does. Each function checks that they still are one.
//!
//! What gives somebody access needs password and code. Otherwise a thief with
//! an administrator's unlocked device could make an account for themselves,
//! and with it take over the others. Taking access away needs only the device,
//! because it may have to be quick.

use connection_manager_trust::keys::DeviceId;
use rusqlite::{Transaction, params};
use zeroize::Zeroizing;

use crate::login::{Account, access, by_name, devices, remove_device};
use crate::secrets::{invitation_hash, random};
use crate::{DeviceInfo, Error, Event, Hub, Proof, Result, Time, account_name, cancel_from, tell};

const INVITATION: Time = 3 * 86400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub name: String,
    pub admin: bool,
    pub disabled: bool,
    /// Has not confirmed the devices since the hub was restored.
    pub restored: bool,
    pub devices: Vec<DeviceInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationInfo {
    pub id: i64,
    pub inviter: Option<String>,
    pub reset_of: Option<String>,
    pub admin: bool,
    pub expires: Time,
    pub cancelled: bool,
    pub used: Option<Time>,
    /// The name that was chosen. Ask the person whether that was them.
    pub used_by: Option<String>,
}

fn admin(tx: &Transaction, device: &DeviceId, now: Time) -> Result<i64> {
    let access = access(tx, device, now)?;
    access
        .admin
        .then_some(access.account)
        .ok_or(Error::NotAllowed)
}

fn check_admin(account: &Account) -> Result<()> {
    account.admin.then_some(()).ok_or(Error::NotAllowed)
}

fn set_admin(tx: &Transaction, by: i64, account: &Account, on: bool, now: Time) -> Result<()> {
    if account.admin == on {
        return Ok(());
    }
    let sql = "UPDATE accounts SET admin = ? WHERE id = ?";
    tx.execute(sql, params![on, account.id])?;
    let event = if on { Event::MadeAdmin } else { Event::NoAdmin };
    tell(tx, account.id, now, event, &name_of(tx, by)?)
}

fn set_disabled(tx: &Transaction, by: i64, account: &Account, on: bool, now: Time) -> Result<()> {
    if account.disabled == on {
        return Ok(());
    }
    let sql = "UPDATE accounts SET disabled = ? WHERE id = ?";
    tx.execute(sql, params![on, account.id])?;
    let event = if on { Event::Disabled } else { Event::Enabled };
    tell(tx, account.id, now, event, &name_of(tx, by)?)
}

fn named(tx: &Transaction, name: &str) -> Result<Account> {
    by_name(tx, &account_name(name)?)?.ok_or(Error::Unknown)
}

/// Is there another administrator than this one?
fn check_not_last(tx: &Transaction, account: i64) -> Result<()> {
    let sql = "SELECT EXISTS (SELECT 1 FROM accounts WHERE admin AND NOT disabled AND id <> ?)";
    if tx.query_row(sql, [account], |r| r.get(0))? {
        return Ok(());
    }
    Err(Error::LastAdmin)
}

fn invite(
    tx: &Transaction,
    inviter: Option<i64>,
    reset: Option<i64>,
    admin: bool,
    keep_devices: bool,
    now: Time,
) -> Result<Zeroizing<[u8; 32]>> {
    let secret = Zeroizing::new(random());
    tx.execute(
        "INSERT INTO invitations (secret, inviter, account, admin, keep_devices, expires)
            VALUES (?, ?, ?, ?, ?, ?)",
        params![
            invitation_hash(&secret),
            inviter,
            reset,
            admin,
            keep_devices,
            now + INVITATION
        ],
    )?;
    Ok(secret)
}

fn reset(
    tx: &Transaction,
    inviter: Option<i64>,
    account: &Account,
    keep_devices: bool,
    now: Time,
) -> Result<Zeroizing<[u8; 32]>> {
    let sql = "UPDATE invitations SET cancelled = 1 WHERE account = ? AND used IS NULL";
    tx.execute(sql, [account.id])?;
    invite(tx, inviter, Some(account.id), false, keep_devices, now)
}

impl Hub {
    /// For the installer, and for a command on the hub's own machine when no
    /// administrator can log in. **Never offer this over a connection.**
    pub fn invite_first(&self, now: Time) -> Result<Zeroizing<[u8; 32]>> {
        self.step(|tx| invite(tx, None, None, true, true, now))
    }

    /// The same for somebody who has an account, for example an administrator
    /// whose login was changed after the backup that was just restored.
    pub fn invite_reset_here(
        &self,
        name: &str,
        keep_devices: bool,
        now: Time,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.step(|tx| {
            let account = named(tx, name)?;
            // The invitation would not work.
            if account.disabled {
                return Err(Error::NotAllowed);
            }
            reset(tx, None, &account, keep_devices, now)
        })
    }

    pub fn invite(&self, proof: Proof, make_admin: bool, now: Time) -> Result<Zeroizing<[u8; 32]>> {
        self.proven(proof, now, |tx, me| {
            check_admin(me)?;
            invite(tx, Some(me.id), None, make_admin, true, now)
        })
    }

    /// An invitation with which the user chooses a new password and
    /// authenticator. The devices stay on the hub if `keep_devices`.
    pub fn invite_reset(
        &self,
        proof: Proof,
        name: &str,
        keep_devices: bool,
        now: Time,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.proven(proof, now, |tx, me| {
            check_admin(me)?;
            let account = named(tx, name)?;
            // They have a password and code, or could not do this.
            if account.id == me.id {
                return Err(Error::NotAllowed);
            }
            reset(tx, Some(me.id), &account, keep_devices, now)
        })
    }

    pub fn cancel(&self, device: &DeviceId, invitation: i64, now: Time) -> Result<()> {
        self.step(|tx| {
            admin(tx, device, now)?;
            let sql = "UPDATE invitations SET cancelled = 1 WHERE id = ? AND used IS NULL";
            match tx.execute(sql, [invitation])? {
                0 => Err(Error::Unknown),
                _ => Ok(()),
            }
        })
    }

    pub fn invitations(&self, device: &DeviceId, now: Time) -> Result<Vec<InvitationInfo>> {
        self.step(|tx| {
            admin(tx, device, now)?;
            let mut query = tx.prepare(
                "SELECT i.id, a.name, r.name, i.admin, i.expires, i.cancelled, i.used, u.name
                FROM invitations i
                LEFT JOIN accounts a ON a.id = i.inviter
                LEFT JOIN accounts r ON r.id = i.account
                LEFT JOIN accounts u ON u.id = i.used_by
                ORDER BY i.id",
            )?;
            let rows = query.query_map([], |r| {
                Ok(InvitationInfo {
                    id: r.get(0)?,
                    inviter: r.get(1)?,
                    reset_of: r.get(2)?,
                    admin: r.get(3)?,
                    expires: r.get(4)?,
                    cancelled: r.get(5)?,
                    used: r.get(6)?,
                    used_by: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn accounts(&self, device: &DeviceId, now: Time) -> Result<Vec<AccountInfo>> {
        self.step(|tx| {
            admin(tx, device, now)?;
            let mut query = tx.prepare(
                "SELECT id, name, admin, disabled, restored FROM accounts ORDER BY name",
            )?;
            let mut rows = query.query([])?;
            let mut all = Vec::new();
            while let Some(r) = rows.next()? {
                all.push(AccountInfo {
                    name: r.get(1)?,
                    admin: r.get(2)?,
                    disabled: r.get(3)?,
                    restored: r.get(4)?,
                    devices: devices(tx, r.get(0)?)?,
                });
            }
            Ok(all)
        })
    }

    pub fn make_admin(&self, proof: Proof, name: &str, now: Time) -> Result<()> {
        self.proven(proof, now, |tx, me| {
            check_admin(me)?;
            set_admin(tx, me.id, &named(tx, name)?, true, now)
        })
    }

    pub fn remove_admin(&self, device: &DeviceId, name: &str, now: Time) -> Result<()> {
        self.step(|tx| {
            let me = admin(tx, device, now)?;
            let account = named(tx, name)?;
            check_not_last(tx, account.id)?;
            cancel_from(tx, account.id)?;
            set_admin(tx, me, &account, false, now)
        })
    }

    /// The account is then as if it were not there, until it is enabled.
    pub fn disable(&self, device: &DeviceId, name: &str, now: Time) -> Result<()> {
        self.step(|tx| {
            let me = admin(tx, device, now)?;
            let account = named(tx, name)?;
            check_not_last(tx, account.id)?;
            cancel_from(tx, account.id)?;
            set_disabled(tx, me, &account, true, now)
        })
    }

    pub fn enable(&self, proof: Proof, name: &str, now: Time) -> Result<()> {
        self.proven(proof, now, |tx, me| {
            check_admin(me)?;
            set_disabled(tx, me.id, &named(tx, name)?, false, now)
        })
    }

    /// Takes anybody's device off the hub, but not off their list of trusted
    /// devices: only they can do that.
    pub fn remove_device(&self, device: &DeviceId, which: &DeviceId, now: Time) -> Result<()> {
        self.step(|tx| {
            admin(tx, device, now)?;
            remove_device(tx, which, now)
        })
    }

    /// After how many days each device must enter a code again; 0 is never.
    pub fn set_code_days(&self, proof: Proof, days: u16, now: Time) -> Result<()> {
        self.proven(proof, now, |tx, me| {
            check_admin(me)?;
            tx.execute("UPDATE hub SET code_days = ?", [days])?;
            Ok(())
        })
    }
}

fn name_of(tx: &Transaction, account: i64) -> Result<String> {
    let sql = "SELECT name FROM accounts WHERE id = ?";
    Ok(tx.query_row(sql, [account], |r| r.get(0))?)
}
