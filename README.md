TrueBloodLabEAAD <img width="50" height="50" alt="logo-true-blood-lab" src="https://github.com/user-attachments/assets/dd1e5c8f-9e59-4405-a118-68ddfa880298" />

Entra Azure Active Directory Lab made fun with True Blood characters.
🩸 True Blood Lab — Hyper-V AD DC + Microsoft Entra Connect Sync
A home-lab build of a hybrid identity environment: a Hyper-V–hosted Active Directory domain controller synced to Microsoft Entra ID (Azure AD) via Entra Connect Sync. This repo documents the full build — including the networking and DNS failures that had to be diagnosed and fixed along the way.
> Built as hands-on practice while studying for Security+, this lab covers the core hybrid-identity stack most orgs run: on-prem AD DS, Hyper-V virtual networking, and cloud directory sync.
---
Why this is here
Anyone can follow a "click Next five times" AD tutorial. This repo is the opposite — it's the troubleshooting log from a build that broke in three different ways before it worked, with the root cause and fix for each. If you're learning Hyper-V/AD/Entra, the failure log is probably more useful than the success screenshot. I just wanted to learn how devices and people are added to Entra from AD. Here are a few of my MANY trial and errors.
Architecture
```mermaid
flowchart TB
    subgraph Host["Physical Host — Windows 11"]
        subgraph HyperV["Hyper-V"]
            DC["Domain Controller VM<br/>Windows Server 2022<br/>Static IP: 10.x.xx.xx<br/>DNS: 127.x.x.x (loopback)"]
            Client["Client VM<br/>Windows 11<br/>DNS: 10.x.xx.xx"]
        end
        vSwitch["External vSwitch<br/>(bound to physical NIC)"]
    end
    NIC["Physical NIC / Router<br/>10.x.xx.xx"]
    AAD["Microsoft Entra ID<br/>Azure AD Tenant"]

    DC <-->|domain join| Client
    DC --- vSwitch
    Client --- vSwitch
    vSwitch --- NIC
    DC -->|Entra Connect Sync| AAD
```
Environment
Component	Value
Hypervisor	Hyper-V on Windows 11
Domain Controller	Windows Server 2022
Domain	`<lab-domain>.local`
Client VM	Windows 11, domain-joined
Identity Sync	Microsoft Entra Connect Sync
Target Tenant	Microsoft Entra ID (Azure AD)
(Hostnames and tenant name in the original notes have been genericized here — and personal details in the screenshots are blacked out.)
The build, in order
Create an External Hyper-V vSwitch bound to a physical NIC, not the Default Switch.
Assign the DC a static IP on the same subnet as everything else.
Point the DC's own DNS to `127.x.x.x` so it resolves its own AD-integrated zone.
Disable DHCP on the DC's NIC.
Point the client VM's DNS at the DC's IP, not the router.
Verify with `nslookup` that the domain and its SRV records resolve.
Join the client to the domain.
Run Entra Connect Sync, pointing it at the on-prem forest.
Trigger and verify the sync cycle with PowerShell.
Failed attempts
Every one of these traces back to one of two root causes: the DC wasn't on a routable IP, or DNS wasn't pointed at the DC itself.
#	What was tried	Why it failed
1	Left DC on the Default Switch	Default Switch is NAT-only — it hands out non-routable `172.x` addresses, invisible to other VMs
2	Bridged the host NIC instead	Bridging conflicted with the host's own network stack — caused IP conflicts, had to be removed
3	Created an External switch on the primary NIC	Adapter was already claimed by another vSwitch — `"already bound to the Microsoft Virtual Switch protocol"`
4	Set DC DNS to the ISP's resolvers	ISP DNS doesn't host the lab's AD zone — SRV record lookups failed, domain join failed
5	Set DC DNS to the router	Same problem — the router isn't authoritative for the AD zone either
6	Manually assigned a static IP, left DNS wrong	Right subnet, still no AD zone resolution — domain join still failed
7	Ran the AD LDS Setup Wizard	Wrong product entirely — AD Lightweight Directory Services is a standalone LDAP instance, not a full AD DS domain controller. Entra Connect needs AD DS
8	Ran Entra Connect's "Connect Directories" step early	`"The domain specified in the credentials does not exist or cannot be contacted"` — the DC's network wasn't stable yet
What actually fixed it
The fix was not one setting — it was recognizing that Hyper-V networking, static IP assignment, and DNS all had to be correct together before AD (and therefore Entra Connect) would work at all:
External vSwitch → routable subnet
DC DNS → loopback (`127.x.x.x`), so it's authoritative for its own zone
Client DNS → the DC's IP, not the router
Once all three were true, `dcdiag`, `nslookup -type=SRV`, domain join, and Entra Connect Sync all succeeded on the first real attempt.
Diagnostic commands used
```powershell
# Full network config on the DC
ipconfig /all

# Confirm the client can resolve the AD domain
nslookup <lab-domain>.local

# Confirm AD SRV records are published (hard requirement for domain join)
nslookup -type=SRV _ldap._tcp.<lab-domain>.local

# Force DNS re-registration after IP/DNS changes
ipconfig /flushdns
ipconfig /registerdns

# Confirm core AD services are running
Get-Service adws, dns, kdc, netlogon | Select Name, Status

# DNS-specific domain controller diagnostics
dcdiag /test:dns

# Confirm outbound connectivity to Entra endpoints before configuring sync
Test-NetConnection login.microsoftonline.com -Port 443

# Trigger an Entra Connect sync cycle manually
Start-ADSyncSyncCycle -PolicyType Initial
```
Lessons learned
Use an External vSwitch, not the Default Switch, for anything that needs to be reachable from other VMs — Default Switch NAT addresses are dead ends.
A domain controller's DNS should point to itself (`127.x.x.x`), never to an ISP or router — this is the single most common home-lab AD failure.
Client VMs must use the DC as their DNS server. Nothing else can resolve the AD zone.
Run `ipconfig /flushdns` and `/registerdns` after any IP/DNS change so the DC republishes its records immediately.
Verify SRV records before attempting a domain join — `nslookup -type=SRV _ldap._tcp.<domain>` failing means the join will fail too.
Delete network bridges before creating an External switch on the same adapter — they conflict.
AD LDS ≠ AD DS. Entra Connect Sync requires a real Active Directory Domain Services domain controller, not a lightweight directory instance.
Verify the on-prem UPN suffix in the Entra ID portal after setup, or users can't SSO with on-prem credentials.
Test connectivity to `login.microsoftonline.com:443` from the DC before configuring Entra Connect — if that fails, sync will too.

Screenshots
<img width="649" height="517" alt="02-hyperv-vswitch-manager" src="https://github.com/user-attachments/assets/428b0994-82dc-4b1e-ba92-5e0ece789d1c" />
<img width="361" height="766" alt="01-windows-features" src="https://github.com/user-attachments/assets/94ac560d-1635-4291-bef3-f27aa5d91ddb" />
<img width="1265" height="653" alt="16-inactive-users-report" src="https://github.com/user-attachments/assets/f78972fe-8f49-4cc3-ba19-13f7c3faba7c" />
<img width="1263" height="617" alt="15-inactive-users-script" src="https://github.com/user-attachments/assets/34ba20cf-c4ba-40b7-92c1-88fac198f2db" />
<img width="953" height="619" alt="14-branded-sign-in" src="https://github.com/user-attachments/assets/ef6ed5f3-475b-472e-8b0e-b06444834cde" />
<img width="1155" height="641" alt="13-dynamic-membership-rule" src="https://github.com/user-attachments/assets/a5a5a782-1680-469a-a9cd-e2617849f885" />
<img width="1157" height="629" alt="12-groups" src="https://github.com/user-attachments/assets/617d722a-d545-43c3-934e-9f59f1ef2316" />
<img width="1151" height="629" alt="11-user-restored" src="https://github.com/user-attachments/assets/d18d3c4d-4ded-4072-a732-3e4f2a2a5f32" />
<img width="1157" height="639" alt="10-deleted-users" src="https://github.com/user-attachments/assets/ccc9b8ee-d284-46fc-ac19-00506f864560" />
<img width="1139" height="629" alt="09-user-deleted" src="https://github.com/user-attachments/assets/70b68f3f-a715-4b88-987e-84012d1c6c7d" />
<img width="985" height="651" alt="08-adsync-synccycle-success" src="https://github.com/user-attachments/assets/771c0efa-1f27-4256-a3b6-464aa335ffc6" />
<img width="987" height="685" alt="07-sync-service-manager" src="https://github.com/user-attachments/assets/eb4bbfd1-4198-4255-b122-b0a07d1a63cb" />
<img width="1019" height="729" alt="06-entra-connect-configuration-complete" src="https://github.com/user-attachments/assets/f2487ea4-278a-41ce-8dcf-3aac2c2c49b8" />
<img width="747" height="645" alt="05-entra-signin-upn-not-added" src="https://github.com/user-attachments/assets/63b109a1-c4da-4408-8236-42499c4d134c" />
<img width="926" height="702" alt="04-entra-connect-directories-error" src="https://github.com/user-attachments/assets/8d960923-1e3b-4506-a36e-e609e34a6407" />
<img width="864" height="622" alt="03-ipconfig-default-switch-nat" src="https://github.com/user-attachments/assets/b838dbb5-fa44-4241-b3ff-7905279a3c08" />
