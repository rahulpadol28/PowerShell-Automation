<#
.SYNOPSIS
    Read-only inventory of one Active Directory forest, to size migration and
    decommissioning work after a merger or acquisition.

.DESCRIPTION
    Walks every domain in the forest and collects what drives migration effort:
    domains and functional levels, domain controllers, sites, trusts, cross-forest
    permissions (foreign security principals), users, groups, service accounts,
    SIDHistory, computers and server OS levels, Kerberos delegation, OUs and GPOs,
    DNS, AD CS, DFS, Exchange, Entra Connect / Cloud Sync, AD FS and schema extensions.

    The script only reads. It changes nothing in Active Directory.

    Output is a folder named ForestInventory_<forest>_<yyyyMMdd_HHmm> containing:
      00_Summary.csv  One row per metric (ID, Section, Metric, Value). Its rows are in
                      the same order as the "Technical Inventory" sheet of the
                      Forest Decommissioning Inventory workbook, so the Value column can
                      be pasted straight into that forest's column.
      *.csv           Detail lists (DCs, trusts, servers, service accounts, GPOs ...).
      Errors.csv      Anything that could not be read. Metrics affected show
                      "Not collected" or "Partial: n" in the summary.

.PARAMETER Server
    A domain controller (or domain DNS name) in the forest to inventory.
    Omit it to inventory the forest of the machine you are running on.

.PARAMETER Credential
    An account in (or trusted by) the target forest. Any authenticated user can read
    most data; Domain Admin or delegated read rights are needed to see fine-grained
    password policies and DNS server zones.

.PARAMETER StaleDays
    Days without a logon after which an enabled account counts as stale. Default 90.

.PARAMETER OutputPath
    Folder in which the results folder is created. Default: the current folder.

.PARAMETER IncludeObjectLists
    Also export full user, group and computer lists (large files, contain names).

.EXAMPLE
    .\Get-ForestInventory.ps1

.EXAMPLE
    .\Get-ForestInventory.ps1 -Server dc01.fabrikam.local -Credential (Get-Credential FABRIKAM\svc-audit) -OutputPath D:\Inventory

.NOTES
    Requirements: Windows PowerShell 5.1 with the ActiveDirectory module (RSAT).
    Optional: DnsServer module (RSAT DNS tools) for zone types and conditional forwarders.
    The machine running it must resolve the target forest's DNS names and reach its
    DCs on TCP 9389 (AD Web Services).
#>
#Requires -Version 5.1
#Requires -Modules ActiveDirectory

[CmdletBinding()]
param(
    [string]$Server,
    [System.Management.Automation.PSCredential]$Credential,
    [ValidateRange(1, 3650)][int]$StaleDays = 90,
    [string]$OutputPath = (Get-Location).Path,
    [switch]$IncludeObjectLists
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -Verbose:$false

# ---------------------------------------------------------------------------
# Metric definitions. The order here is the row order of 00_Summary.csv and of
# the Technical Inventory sheet. Do not reorder without updating the workbook.
# ---------------------------------------------------------------------------
$MetricDefinitions = @(
    @('FD01', 'Forest and domains', 'Forest name'),
    @('FD02', 'Forest and domains', 'Forest functional level'),
    @('FD03', 'Forest and domains', 'Domains in forest'),
    @('FD04', 'Forest and domains', 'Domain names'),
    @('FD05', 'Forest and domains', 'Lowest domain functional level'),
    @('FD06', 'Forest and domains', 'Schema version'),
    @('FD07', 'Forest and domains', 'AD Recycle Bin enabled'),
    @('FD08', 'Forest and domains', 'Tombstone lifetime (days)'),
    @('FD09', 'Forest and domains', 'Additional UPN suffixes'),
    @('FD10', 'Forest and domains', 'Forest created'),

    @('DC01', 'Domain controllers and sites', 'Domain controllers'),
    @('DC02', 'Domain controllers and sites', 'Read-only domain controllers'),
    @('DC03', 'Domain controllers and sites', 'Global catalog servers'),
    @('DC04', 'Domain controllers and sites', 'DCs on Windows Server 2012 R2 or older'),
    @('DC05', 'Domain controllers and sites', 'AD sites'),
    @('DC06', 'Domain controllers and sites', 'AD subnets'),
    @('DC07', 'Domain controllers and sites', 'Site links'),

    @('TR01', 'Trusts and cross-forest access', 'External and forest trusts'),
    @('TR02', 'Trusts and cross-forest access', 'Forest trusts'),
    @('TR03', 'Trusts and cross-forest access', 'External or realm trusts'),
    @('TR04', 'Trusts and cross-forest access', 'Two-way trusts'),
    @('TR05', 'Trusts and cross-forest access', 'Trusts with SID filtering relaxed'),
    @('TR06', 'Trusts and cross-forest access', 'Foreign security principals'),

    @('ID01', 'Users and groups', 'User accounts'),
    @('ID02', 'Users and groups', 'Enabled user accounts'),
    @('ID03', 'Users and groups', 'Stale enabled users'),
    @('ID04', 'Users and groups', 'Enabled users with password never expires'),
    @('ID05', 'Users and groups', 'Enabled accounts with adminCount=1'),
    @('ID06', 'Users and groups', 'User accounts with SPNs (service accounts)'),
    @('ID07', 'Users and groups', 'Managed service accounts (gMSA/sMSA)'),
    @('ID08', 'Users and groups', 'Objects with SIDHistory'),
    @('ID09', 'Users and groups', 'Contacts'),
    @('ID10', 'Users and groups', 'Groups'),
    @('ID11', 'Users and groups', 'Security groups'),
    @('ID12', 'Users and groups', 'Distribution groups'),
    @('ID13', 'Users and groups', 'Empty groups'),

    @('CW01', 'Computers and workloads', 'Computer accounts'),
    @('CW02', 'Computers and workloads', 'Enabled computer accounts'),
    @('CW03', 'Computers and workloads', 'Stale enabled computers'),
    @('CW04', 'Computers and workloads', 'Member servers (enabled, Windows)'),
    @('CW05', 'Computers and workloads', 'Workstations (enabled, Windows)'),
    @('CW06', 'Computers and workloads', 'Non-Windows computer objects (enabled)'),
    @('CW07', 'Computers and workloads', 'Computer objects with no OS recorded (enabled)'),
    @('CW08', 'Computers and workloads', 'Member servers on Windows Server 2012 R2 or older'),
    @('CW09', 'Computers and workloads', 'Non-DC accounts with unconstrained delegation'),
    @('CW10', 'Computers and workloads', 'Accounts with constrained or resource-based delegation'),

    @('GP01', 'OUs and Group Policy', 'Organizational units'),
    @('GP02', 'OUs and Group Policy', 'OUs blocking GPO inheritance'),
    @('GP03', 'OUs and Group Policy', 'Group Policy Objects'),
    @('GP04', 'OUs and Group Policy', 'Unlinked GPOs'),
    @('GP05', 'OUs and Group Policy', 'Fine-grained password policies'),

    @('IS01', 'Infrastructure services', 'AD-integrated DNS zones'),
    @('IS02', 'Infrastructure services', 'Conditional forwarders'),
    @('IS03', 'Infrastructure services', 'Enterprise certificate authorities'),
    @('IS04', 'Infrastructure services', 'Certificate templates published'),
    @('IS05', 'Infrastructure services', 'Domain-based DFS namespaces'),
    @('IS06', 'Infrastructure services', 'Published printers'),
    @('IS07', 'Infrastructure services', 'ConfigMgr management points'),

    @('EX01', 'Exchange and messaging', 'Exchange organization'),
    @('EX02', 'Exchange and messaging', 'Exchange servers'),
    @('EX03', 'Exchange and messaging', 'Exchange schema version'),
    @('EX04', 'Exchange and messaging', 'On-premises mailboxes'),
    @('EX05', 'Exchange and messaging', 'Remote (Exchange Online) mailboxes'),
    @('EX06', 'Exchange and messaging', 'Mail-enabled objects'),

    @('CL01', 'Cloud and federation', 'Entra Connect connector accounts'),
    @('CL02', 'Cloud and federation', 'Entra Cloud Sync agent accounts'),
    @('CL03', 'Cloud and federation', 'Seamless SSO account (AZUREADSSOACC)'),
    @('CL04', 'Cloud and federation', 'Hybrid join tenant (SCP)'),
    @('CL05', 'Cloud and federation', 'AD FS configuration found'),

    @('SC01', 'Schema extensions', 'Legacy LAPS schema'),
    @('SC02', 'Schema extensions', 'Windows LAPS schema'),
    @('SC03', 'Schema extensions', 'Skype for Business / Lync schema'),
    @('SC04', 'Schema extensions', 'ConfigMgr schema'),
    @('SC05', 'Schema extensions', 'Schema objects added after forest build')
)

# Metrics that are summed across domains start at zero.
$CountMetrics = @(
    'DC01', 'DC02', 'DC03', 'DC04',
    'TR01', 'TR02', 'TR03', 'TR04', 'TR05', 'TR06',
    'ID01', 'ID02', 'ID03', 'ID04', 'ID05', 'ID06', 'ID07', 'ID08', 'ID09', 'ID10', 'ID11', 'ID12', 'ID13',
    'CW01', 'CW02', 'CW03', 'CW04', 'CW05', 'CW06', 'CW07', 'CW08', 'CW09', 'CW10',
    'GP01', 'GP02', 'GP03', 'GP05',
    'IS05', 'IS06', 'IS07',
    'EX04', 'EX05', 'EX06',
    'CL01', 'CL02', 'CL03'
)

$ServerOsPattern  = 'Windows.*Server|Hyper-V Server|Azure Stack HCI'
$WindowsOsPattern = 'Windows|Hyper-V Server|Azure Stack HCI'
$LegacyOsPattern  = '\b(2000|2003|2008|2012)\b'
$SchemaVersions   = @{ 13 = '2000'; 30 = '2003'; 31 = '2003 R2'; 44 = '2008'; 47 = '2008 R2'; 56 = '2012';
                       69 = '2012 R2'; 87 = '2016'; 88 = '2019/2022'; 91 = '2025' }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
$script:M             = @{}
$script:Errors        = New-Object System.Collections.Generic.List[object]
$script:FailedMetrics = New-Object 'System.Collections.Generic.HashSet[string]'
$script:LinkedGpos    = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($id in $CountMetrics) { $script:M[$id] = 0 }

function Invoke-Collect {
    # Runs one collection step. On failure, logs the error and marks its metrics.
    param(
        [Parameter(Mandatory)][string]$CollectArea,
        [string]$CollectTarget = '',
        [string[]]$CollectMetrics = @(),
        [Parameter(Mandatory)][scriptblock]$CollectBlock
    )
    try { & $CollectBlock }
    catch {
        foreach ($mid in $CollectMetrics) { [void]$script:FailedMetrics.Add($mid) }
        $script:Errors.Add([pscustomobject]@{
            Area    = $CollectArea
            Target  = $CollectTarget
            Metrics = ($CollectMetrics -join ', ')
            Error   = $_.Exception.Message
        })
        Write-Warning ('{0} [{1}]: {2}' -f $CollectArea, $CollectTarget, $_.Exception.Message)
    }
}

function Add-Count {
    param([string]$Id, [long]$Value)
    if (-not $script:M.ContainsKey($Id)) { $script:M[$Id] = 0 }
    $script:M[$Id] += $Value
}

function Set-Metric {
    param([string]$Id, $Value)
    $script:M[$Id] = $Value
}

function Get-ItemCount {
    param($Value)
    if ($null -eq $Value) { 0 } else { @($Value).Count }
}

function Get-ADArgs {
    param([string]$Target)
    $h = @{}
    if ($Target)     { $h['Server'] = $Target }
    if ($Credential) { $h['Credential'] = $Credential }
    $h
}

function Test-ADPath {
    # True if the object exists; false only when AD says it does not.
    param([string]$DistinguishedName, [hashtable]$AdArgs)
    try { [void](Get-ADObject -Identity $DistinguishedName @AdArgs); $true }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] { $false }
}

function Add-GpLinks {
    param([string]$GpLink)
    if ($GpLink) {
        foreach ($hit in [regex]::Matches($GpLink, '\{[0-9A-Fa-f\-]{36}\}')) { [void]$script:LinkedGpos.Add($hit.Value) }
    }
}

function Get-CnFromDn {
    param([string]$Dn)
    if ($Dn) { (($Dn -split ',(?=(?:CN|OU|DC)=)')[0]) -replace '^(CN|OU|DC)=', '' }
}

function Export-Rows {
    param($Rows, [string]$Name)
    $r = @($Rows | Where-Object { $null -ne $_ })
    if ($r.Count -gt 0) {
        $r | Export-Csv -Path (Join-Path $script:OutDir $Name) -NoTypeInformation -Encoding UTF8
    }
}

# Detail lists
$DomainRows   = New-Object System.Collections.Generic.List[object]
$DcRows       = New-Object System.Collections.Generic.List[object]
$TrustRows    = New-Object System.Collections.Generic.List[object]
$PrivRows     = New-Object System.Collections.Generic.List[object]
$AdminCtRows  = New-Object System.Collections.Generic.List[object]
$SvcRows      = New-Object System.Collections.Generic.List[object]
$ServerRows   = New-Object System.Collections.Generic.List[object]
$OtherCompRows= New-Object System.Collections.Generic.List[object]
$DelegRows    = New-Object System.Collections.Generic.List[object]
$SidRows      = New-Object System.Collections.Generic.List[object]
$FspRows      = New-Object System.Collections.Generic.List[object]
$GpoRows      = New-Object System.Collections.Generic.List[object]
$FgppRows     = New-Object System.Collections.Generic.List[object]
$AdZoneRows   = New-Object System.Collections.Generic.List[object]
$DnsSrvRows   = New-Object System.Collections.Generic.List[object]
$SyncRows     = New-Object System.Collections.Generic.List[object]
$UserRows     = New-Object System.Collections.Generic.List[object]
$GroupRows    = New-Object System.Collections.Generic.List[object]
$CompRows     = New-Object System.Collections.Generic.List[object]
$DomainModes  = New-Object System.Collections.Generic.List[object]
$AdfsDomains  = New-Object System.Collections.Generic.List[string]
$script:ForestCreated      = $null
$script:HasExchangeSchema  = $false
$script:DnsServerCollected = $false
$HasDnsModule = [bool](Get-Module -ListAvailable -Name DnsServer)

# ---------------------------------------------------------------------------
# Forest
# ---------------------------------------------------------------------------
Write-Host 'Reading forest...' -ForegroundColor Cyan
$rootArgs = Get-ADArgs $Server
$forest   = Get-ADForest @rootArgs
$rootDse  = Get-ADRootDSE @rootArgs
$configNC = $rootDse.configurationNamingContext
$schemaNC = $rootDse.schemaNamingContext

$serverDomain = $null
if ($Server) { $serverDomain = (Get-ADDomain @rootArgs).DNSRoot }
function Get-DomainTarget {
    param([string]$DomainName)
    if ($Server -and $DomainName -eq $serverDomain) { $Server } else { $DomainName }
}

$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$script:OutDir = Join-Path $OutputPath ('ForestInventory_{0}_{1}' -f $forest.Name, $stamp)
New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null

Set-Metric 'FD01' $forest.Name
Set-Metric 'FD02' ([string]$forest.ForestMode)
Set-Metric 'FD03' (Get-ItemCount $forest.Domains)
Set-Metric 'FD04' (@($forest.Domains) -join '; ')
Set-Metric 'FD09' (Get-ItemCount $forest.UPNSuffixes)

Export-Rows ([pscustomobject]@{
    Name               = $forest.Name
    ForestMode         = [string]$forest.ForestMode
    RootDomain         = $forest.RootDomain
    SchemaMaster       = $forest.SchemaMaster
    DomainNamingMaster = $forest.DomainNamingMaster
    Domains            = (@($forest.Domains) -join '; ')
    GlobalCatalogs     = (@($forest.GlobalCatalogs) -join '; ')
    UPNSuffixes        = (@($forest.UPNSuffixes) -join '; ')
    SPNSuffixes        = (@($forest.SPNSuffixes) -join '; ')
}) 'Forest.csv'

Invoke-Collect 'Schema version' $forest.Name @('FD06', 'FD10', 'SC05') {
    $s = Get-ADObject -Identity $schemaNC -Properties objectVersion, whenCreated @rootArgs
    $label = $SchemaVersions[[int]$s.objectVersion]
    Set-Metric 'FD06' $(if ($label) { '{0} (Windows Server {1})' -f $s.objectVersion, $label } else { [string]$s.objectVersion })
    Set-Metric 'FD10' $s.whenCreated.ToString('yyyy-MM-dd')
    $script:ForestCreated = $s.whenCreated
}

Invoke-Collect 'Recycle Bin' $forest.Name @('FD07') {
    $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" @rootArgs
    $on = $rb -and (Get-ItemCount $rb.EnabledScopes) -gt 0
    Set-Metric 'FD07' $(if ($on) { 'Yes' } else { 'No' })
}

Invoke-Collect 'Tombstone lifetime' $forest.Name @('FD08') {
    $ds = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$configNC" -Properties tombstoneLifetime @rootArgs
    Set-Metric 'FD08' $(if ($ds.tombstoneLifetime) { [int]$ds.tombstoneLifetime } else { 60 })
}

Invoke-Collect 'Sites' $forest.Name @('DC05', 'DC06', 'DC07', 'GP04') {
    $sites   = @(Get-ADReplicationSite -Filter * -Properties Description, gPLink @rootArgs)
    $subnets = @(Get-ADReplicationSubnet -Filter * -Properties Description @rootArgs)
    $links   = @(Get-ADReplicationSiteLink -Filter * @rootArgs)
    Set-Metric 'DC05' $sites.Count
    Set-Metric 'DC06' $subnets.Count
    Set-Metric 'DC07' $links.Count
    foreach ($s in $sites) { Add-GpLinks $s.gPLink }
    Export-Rows ($sites | ForEach-Object {
        $siteDn = $_.DistinguishedName
        [pscustomobject]@{
            Site        = $_.Name
            Description = $_.Description
            Subnets     = @($subnets | Where-Object { $_.Site -eq $siteDn }).Count
            GPOsLinked  = [bool]$_.gPLink
        }
    }) 'Sites.csv'
    Export-Rows ($subnets | Select-Object Name, @{ n = 'Site'; e = { Get-CnFromDn $_.Site } }, Location, Description) 'Subnets.csv'
    Export-Rows ($links | Select-Object Name, Cost, ReplicationFrequencyInMinutes,
        @{ n = 'Sites'; e = { (@($_.SitesIncluded) | ForEach-Object { Get-CnFromDn $_ }) -join '; ' } }) 'SiteLinks.csv'
}

Invoke-Collect 'AD CS' $forest.Name @('IS03', 'IS04') {
    $pkiBase = "CN=Public Key Services,CN=Services,$configNC"
    $enrollBase = "CN=Enrollment Services,$pkiBase"
    if (Test-ADPath $enrollBase $rootArgs) {
        $cas = @(Get-ADObject -SearchBase $enrollBase -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName, certificateTemplates, whenCreated @rootArgs)
        $templates = @($cas | ForEach-Object { @($_.certificateTemplates) } | Where-Object { $_ } | Sort-Object -Unique)
        Set-Metric 'IS03' $cas.Count
        Set-Metric 'IS04' $templates.Count
        Export-Rows ($cas | Select-Object @{ n = 'CAName'; e = { $_.Name } }, dNSHostName, whenCreated,
            @{ n = 'TemplatesPublished'; e = { Get-ItemCount $_.certificateTemplates } },
            @{ n = 'Templates'; e = { @($_.certificateTemplates) -join '; ' } }) 'CertificateAuthorities.csv'
    }
    else { Set-Metric 'IS03' 0; Set-Metric 'IS04' 0 }
}

Invoke-Collect 'Exchange schema' $forest.Name @('EX03') {
    $ex = Get-ADObject -SearchBase $schemaNC -SearchScope OneLevel -LDAPFilter '(cn=ms-Exch-Schema-Version-Pt)' -Properties rangeUpper @rootArgs
    if ($ex) { Set-Metric 'EX03' $ex.rangeUpper; $script:HasExchangeSchema = $true }
    else     { Set-Metric 'EX03' 'Not extended' }
}

Invoke-Collect 'Exchange configuration' $forest.Name @('EX01', 'EX02') {
    $exBase = "CN=Microsoft Exchange,CN=Services,$configNC"
    if ($script:HasExchangeSchema -and (Test-ADPath $exBase $rootArgs)) {
        $org = Get-ADObject -SearchBase $exBase -SearchScope OneLevel -LDAPFilter '(objectClass=msExchOrganizationContainer)' @rootArgs | Select-Object -First 1
        $exs = @(Get-ADObject -SearchBase $exBase -LDAPFilter '(objectClass=msExchExchangeServer)' -Properties serialNumber, msExchCurrentServerRoles, whenCreated @rootArgs)
        Set-Metric 'EX01' $(if ($org) { $org.Name } else { 'None' })
        Set-Metric 'EX02' $exs.Count
        Export-Rows ($exs | Select-Object Name, @{ n = 'Version'; e = { @($_.serialNumber) -join ' ' } },
            @{ n = 'RolesBitmask'; e = { $_.msExchCurrentServerRoles } }, whenCreated) 'ExchangeServers.csv'
    }
    else { Set-Metric 'EX01' 'None'; Set-Metric 'EX02' 0 }
}

Invoke-Collect 'Hybrid join SCP' $forest.Name @('CL04') {
    $scpDn = "CN=62a0ff2e-97b9-4513-943f-0d221bd30080,CN=Device Registration Configuration,CN=Services,$configNC"
    if (Test-ADPath $scpDn $rootArgs) {
        $scp = Get-ADObject -Identity $scpDn -Properties keywords @rootArgs
        $tenant = @($scp.keywords) | Where-Object { $_ -like 'azureADName:*' } | Select-Object -First 1
        Set-Metric 'CL04' $(if ($tenant) { $tenant -replace '^azureADName:', '' } else { 'Configured' })
    }
    else { Set-Metric 'CL04' 'Not configured' }
}

Invoke-Collect 'Schema extensions' $forest.Name @('SC01', 'SC02', 'SC03', 'SC04', 'SC05') {
    $checks = [ordered]@{ SC01 = 'ms-Mcs-AdmPwd'; SC02 = 'msLAPS-Password'; SC03 = 'msRTCSIP-PrimaryUserAddress'; SC04 = 'mSSMSManagementPoint' }
    foreach ($key in @($checks.Keys)) {
        $hit = Get-ADObject -SearchBase $schemaNC -SearchScope OneLevel -LDAPFilter "(lDAPDisplayName=$($checks[$key]))" @rootArgs
        Set-Metric $key $(if ($hit) { 'Yes' } else { 'No' })
    }
    if ($script:ForestCreated) {
        $since = $script:ForestCreated.AddDays(1).ToUniversalTime().ToString('yyyyMMddHHmmss.0Z')
        $ext = @(Get-ADObject -SearchBase $schemaNC -SearchScope OneLevel `
            -LDAPFilter "(&(|(objectClass=attributeSchema)(objectClass=classSchema))(whenCreated>=$since))" `
            -Properties lDAPDisplayName, whenCreated @rootArgs)
        Set-Metric 'SC05' $ext.Count
        Export-Rows ($ext | Sort-Object whenCreated | Select-Object lDAPDisplayName,
            @{ n = 'Type'; e = { $_.ObjectClass } }, @{ n = 'Created'; e = { $_.whenCreated.ToString('yyyy-MM-dd') } }) 'SchemaExtensions.csv'
    }
}

# ---------------------------------------------------------------------------
# Domains
# ---------------------------------------------------------------------------
$DomainMetrics = @(
    'FD05', 'DC01', 'DC02', 'DC03', 'DC04', 'TR01', 'TR02', 'TR03', 'TR04', 'TR05', 'TR06',
    'ID01', 'ID02', 'ID03', 'ID04', 'ID05', 'ID06', 'ID07', 'ID08', 'ID09', 'ID10', 'ID11', 'ID12', 'ID13',
    'CW01', 'CW02', 'CW03', 'CW04', 'CW05', 'CW06', 'CW07', 'CW08', 'CW09', 'CW10',
    'GP01', 'GP02', 'GP03', 'GP04', 'GP05', 'IS01', 'IS05', 'IS06', 'IS07', 'EX04', 'EX05', 'EX06',
    'CL01', 'CL02', 'CL03', 'CL05'
)
$cutDate = (Get-Date).AddDays(-$StaleDays)
$domainList = @($forest.Domains)
$n = 0

foreach ($domainName in $domainList) {
    $n++
    Write-Progress -Activity 'Forest inventory' -Status $domainName -PercentComplete (100 * $n / $domainList.Count)
    Write-Host "Reading domain $domainName ..." -ForegroundColor Cyan

    $target = Get-DomainTarget $domainName
    $a = Get-ADArgs $target
    $d = Invoke-Collect 'Domain' $domainName $DomainMetrics { Get-ADDomain -Identity $domainName @a }
    if (-not $d) { continue }
    $domainDn = $d.DistinguishedName
    $DomainModes.Add($d.DomainMode)

    $row = [ordered]@{
        Domain = $d.DNSRoot; NetBIOS = $d.NetBIOSName; DomainMode = [string]$d.DomainMode
        PDCEmulator = $d.PDCEmulator; RIDMaster = $d.RIDMaster; InfrastructureMaster = $d.InfrastructureMaster
        ParentDomain = $d.ParentDomain; DCs = $null; Users = $null; EnabledUsers = $null
        Computers = $null; MemberServers = $null; Workstations = $null; Groups = $null; OUs = $null; GPOs = $null
        MinPasswordLength = $null; MaxPasswordAgeDays = $null; LockoutThreshold = $null; KrbtgtPasswordLastSet = $null
    }

    # Domain controllers
    Invoke-Collect 'Domain controllers' $domainName @('DC01', 'DC02', 'DC03', 'DC04') {
        $dcs = @(Get-ADDomainController -Filter * @a)
        foreach ($x in $dcs) {
            $DcRows.Add([pscustomobject]@{
                Domain = $domainName; Name = $x.Name; HostName = $x.HostName; Site = $x.Site
                IPv4Address = $x.IPv4Address; OperatingSystem = $x.OperatingSystem
                IsGlobalCatalog = $x.IsGlobalCatalog; IsReadOnly = $x.IsReadOnly
                FSMORoles = (@($x.OperationMasterRoles) -join ', ')
                LegacyOS = ($x.OperatingSystem -match $LegacyOsPattern)
            })
        }
        Add-Count 'DC01' $dcs.Count
        Add-Count 'DC02' (@($dcs | Where-Object { $_.IsReadOnly }).Count)
        Add-Count 'DC03' (@($dcs | Where-Object { $_.IsGlobalCatalog }).Count)
        Add-Count 'DC04' (@($dcs | Where-Object { $_.OperatingSystem -match $LegacyOsPattern }).Count)
        $row.DCs = $dcs.Count
    }

    # Password policy and krbtgt
    Invoke-Collect 'Password policy' $domainName @() {
        $pp = Get-ADDefaultDomainPasswordPolicy -Identity $domainName @a
        $row.MinPasswordLength  = $pp.MinPasswordLength
        $row.MaxPasswordAgeDays = [int]$pp.MaxPasswordAge.TotalDays
        $row.LockoutThreshold   = $pp.LockoutThreshold
        $k = Get-ADUser -Identity krbtgt -Properties PasswordLastSet @a
        $row.KrbtgtPasswordLastSet = $k.PasswordLastSet
    }

    # Trusts
    Invoke-Collect 'Trusts' $domainName @('TR01', 'TR02', 'TR03', 'TR04', 'TR05') {
        $trusts = @(Get-ADTrust -Filter * -Properties whenCreated @a)
        foreach ($t in $trusts) {
            if ($t.IntraForest) { continue }
            $relaxed = ($t.ForestTransitive -and $t.SIDFilteringForestAware) -or ((-not $t.ForestTransitive) -and (-not $t.SIDFilteringQuarantined))
            $kind = if ($t.ForestTransitive) { 'Forest' } elseif ([string]$t.TrustType -eq 'MIT') { 'Realm (MIT)' } else { 'External' }
            $TrustRows.Add([pscustomobject]@{
                Domain = $domainName; TrustPartner = $t.Target; Kind = $kind; Direction = [string]$t.Direction
                TrustType = [string]$t.TrustType; SelectiveAuthentication = $t.SelectiveAuthentication
                SIDFilteringQuarantined = $t.SIDFilteringQuarantined; SIDHistoryEnabled = $t.SIDFilteringForestAware
                SIDFilteringRelaxed = $relaxed; TGTDelegation = $t.TGTDelegation; UsesAESKeys = $t.UsesAESKeys
                Created = $t.whenCreated
            })
            Add-Count 'TR01' 1
            if ($kind -eq 'Forest') { Add-Count 'TR02' 1 } else { Add-Count 'TR03' 1 }
            if ([string]$t.Direction -eq 'BiDirectional') { Add-Count 'TR04' 1 }
            if ($relaxed) { Add-Count 'TR05' 1 }
        }
    }

    # Foreign security principals (cross-forest group memberships)
    Invoke-Collect 'Foreign security principals' $domainName @('TR06') {
        $fspBase = "CN=ForeignSecurityPrincipals,$domainDn"
        if (Test-ADPath $fspBase $a) {
            $fsps = @(Get-ADObject -SearchBase $fspBase -LDAPFilter '(&(objectClass=foreignSecurityPrincipal)(cn=S-1-5-21-*))' -Properties memberOf @a)
            Add-Count 'TR06' $fsps.Count
            foreach ($f in $fsps) {
                $FspRows.Add([pscustomobject]@{
                    Domain = $domainName; SID = $f.Name; SourceDomainSID = ($f.Name -replace '-\d+$', '')
                    GroupCount = (Get-ItemCount $f.memberOf)
                    MemberOf = ((@($f.memberOf) | ForEach-Object { Get-CnFromDn $_ }) -join '; ')
                })
            }
        }
    }

    # Users
    Invoke-Collect 'Users' $domainName @('ID01', 'ID02', 'ID03', 'ID04', 'ID05', 'ID06') {
        $users = @(Get-ADUser -Filter * -Properties LastLogonDate, PasswordNeverExpires, PasswordLastSet, servicePrincipalName, adminCount, whenCreated, Description @a)
        $enabled = @($users | Where-Object { $_.Enabled })
        $stale   = @($enabled | Where-Object { $_.whenCreated -lt $cutDate -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $cutDate) })
        $pne     = @($enabled | Where-Object { $_.PasswordNeverExpires })
        $adminCt = @($enabled | Where-Object { $_.adminCount -eq 1 })
        $spnUsers = @($users | Where-Object { (Get-ItemCount $_.servicePrincipalName) -gt 0 -and $_.SamAccountName -notlike 'krbtgt*' })

        Add-Count 'ID01' $users.Count
        Add-Count 'ID02' $enabled.Count
        Add-Count 'ID03' $stale.Count
        Add-Count 'ID04' $pne.Count
        Add-Count 'ID05' $adminCt.Count
        Add-Count 'ID06' $spnUsers.Count
        $row.Users = $users.Count
        $row.EnabledUsers = $enabled.Count

        foreach ($u in $adminCt) {
            $AdminCtRows.Add([pscustomobject]@{
                Domain = $domainName; SamAccountName = $u.SamAccountName; Name = $u.Name
                PasswordNeverExpires = $u.PasswordNeverExpires; PasswordLastSet = $u.PasswordLastSet
                LastLogonDate = $u.LastLogonDate; DistinguishedName = $u.DistinguishedName
            })
        }
        foreach ($u in $spnUsers) {
            $SvcRows.Add([pscustomobject]@{
                Domain = $domainName; Type = 'User with SPN'; SamAccountName = $u.SamAccountName; Enabled = $u.Enabled
                PasswordNeverExpires = $u.PasswordNeverExpires; PasswordLastSet = $u.PasswordLastSet
                LastLogonDate = $u.LastLogonDate; SPNs = (@($u.servicePrincipalName) -join '; ')
                Description = $u.Description; DistinguishedName = $u.DistinguishedName
            })
        }
        if ($IncludeObjectLists) {
            foreach ($u in $users) {
                $UserRows.Add([pscustomobject]@{
                    Domain = $domainName; SamAccountName = $u.SamAccountName; UserPrincipalName = $u.UserPrincipalName
                    Name = $u.Name; Enabled = $u.Enabled; LastLogonDate = $u.LastLogonDate
                    Stale = ($u.Enabled -and $u.whenCreated -lt $cutDate -and (-not $u.LastLogonDate -or $u.LastLogonDate -lt $cutDate))
                    PasswordNeverExpires = $u.PasswordNeverExpires; HasSPN = ((Get-ItemCount $u.servicePrincipalName) -gt 0)
                    AdminCount = $u.adminCount; Created = $u.whenCreated; DistinguishedName = $u.DistinguishedName
                })
            }
        }
    }

    # Privileged groups (recursive membership)
    $sid = $d.DomainSID.Value
    $privGroups = @("$sid-512", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-551')
    if ($domainName -eq $forest.RootDomain) { $privGroups += "$sid-519", "$sid-518" }
    foreach ($gSid in $privGroups) {
        Invoke-Collect 'Privileged group members' "$domainName $gSid" @() {
            $g = Get-ADGroup -Identity $gSid @a
            foreach ($mbr in @(Get-ADGroupMember -Identity $g -Recursive @a)) {
                $PrivRows.Add([pscustomobject]@{
                    Domain = $domainName; Group = $g.Name; Member = $mbr.SamAccountName
                    MemberType = $mbr.objectClass; MemberDN = $mbr.distinguishedName
                })
            }
        }
    }

    # Managed service accounts
    Invoke-Collect 'Managed service accounts' $domainName @('ID07', 'CL02') {
        $msas = @(Get-ADServiceAccount -Filter * -Properties servicePrincipalName, whenCreated, Description @a)
        Add-Count 'ID07' $msas.Count
        Add-Count 'CL02' (@($msas | Where-Object { $_.Name -like 'provAgentgMSA*' -or $_.Name -like 'pGMSA_*' }).Count)
        foreach ($s in $msas) {
            $SvcRows.Add([pscustomobject]@{
                Domain = $domainName; Type = $s.ObjectClass; SamAccountName = $s.SamAccountName; Enabled = $s.Enabled
                PasswordNeverExpires = $null; PasswordLastSet = $null; LastLogonDate = $null
                SPNs = (@($s.servicePrincipalName) -join '; '); Description = $s.Description
                DistinguishedName = $s.DistinguishedName
            })
        }
    }

    # SIDHistory
    Invoke-Collect 'SIDHistory' $domainName @('ID08') {
        $sh = @(Get-ADObject -LDAPFilter '(sIDHistory=*)' -Properties sIDHistory, sAMAccountName @a)
        Add-Count 'ID08' $sh.Count
        foreach ($o in $sh) {
            $SidRows.Add([pscustomobject]@{
                Domain = $domainName; Name = $o.Name; SamAccountName = $o.sAMAccountName; ObjectClass = $o.ObjectClass
                SIDHistoryCount = (Get-ItemCount $o.sIDHistory)
                SIDHistory = ((@($o.sIDHistory) | ForEach-Object { $_.ToString() }) -join '; ')
            })
        }
    }

    # Contacts
    Invoke-Collect 'Contacts' $domainName @('ID09') {
        Add-Count 'ID09' (@(Get-ADObject -LDAPFilter '(&(objectCategory=person)(objectClass=contact))' @a).Count)
    }

    # Groups
    Invoke-Collect 'Groups' $domainName @('ID10', 'ID11', 'ID12', 'ID13') {
        $grp = @(Get-ADGroup -Filter * @a)
        $empty = @(Get-ADGroup -LDAPFilter '(!(member=*))' @a)
        Add-Count 'ID10' $grp.Count
        Add-Count 'ID11' (@($grp | Where-Object { [string]$_.GroupCategory -eq 'Security' }).Count)
        Add-Count 'ID12' (@($grp | Where-Object { [string]$_.GroupCategory -eq 'Distribution' }).Count)
        Add-Count 'ID13' $empty.Count
        $row.Groups = $grp.Count
        if ($IncludeObjectLists) {
            $emptySet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($e in $empty) { [void]$emptySet.Add($e.DistinguishedName) }
            foreach ($g in $grp) {
                $GroupRows.Add([pscustomobject]@{
                    Domain = $domainName; Name = $g.Name; SamAccountName = $g.SamAccountName
                    Category = [string]$g.GroupCategory; Scope = [string]$g.GroupScope
                    Empty = $emptySet.Contains($g.DistinguishedName); DistinguishedName = $g.DistinguishedName
                })
            }
        }
    }

    # Computers
    Invoke-Collect 'Computers' $domainName @('CW01', 'CW02', 'CW03', 'CW04', 'CW05', 'CW06', 'CW07', 'CW08') {
        $comps = @(Get-ADComputer -Filter * -Properties OperatingSystem, OperatingSystemVersion, LastLogonDate, whenCreated, primaryGroupID, DNSHostName @a)
        $en = @($comps | Where-Object { $_.Enabled })
        $stale = @($en | Where-Object { $_.whenCreated -lt $cutDate -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $cutDate) })
        $servers = @($en | Where-Object { $_.primaryGroupID -notin 516, 521 -and $_.OperatingSystem -match $ServerOsPattern })
        $workst  = @($en | Where-Object { $_.OperatingSystem -match 'Windows' -and $_.OperatingSystem -notmatch $ServerOsPattern })
        $nonWin  = @($en | Where-Object { $_.OperatingSystem -and $_.OperatingSystem -notmatch $WindowsOsPattern })
        $noOs    = @($en | Where-Object { -not $_.OperatingSystem })
        $legacy  = @($servers | Where-Object { $_.OperatingSystem -match $LegacyOsPattern })

        Add-Count 'CW01' $comps.Count
        Add-Count 'CW02' $en.Count
        Add-Count 'CW03' $stale.Count
        Add-Count 'CW04' $servers.Count
        Add-Count 'CW05' $workst.Count
        Add-Count 'CW06' $nonWin.Count
        Add-Count 'CW07' $noOs.Count
        Add-Count 'CW08' $legacy.Count
        $row.Computers = $comps.Count
        $row.MemberServers = $servers.Count
        $row.Workstations = $workst.Count

        foreach ($c in $servers) {
            $ServerRows.Add([pscustomobject]@{
                Domain = $domainName; Name = $c.Name; DNSHostName = $c.DNSHostName
                OperatingSystem = $c.OperatingSystem; OSVersion = $c.OperatingSystemVersion
                LastLogonDate = $c.LastLogonDate
                Stale = ($c.whenCreated -lt $cutDate -and (-not $c.LastLogonDate -or $c.LastLogonDate -lt $cutDate))
                LegacyOS = ($c.OperatingSystem -match $LegacyOsPattern); DistinguishedName = $c.DistinguishedName
            })
        }
        foreach ($c in @($nonWin + $noOs)) {
            $OtherCompRows.Add([pscustomobject]@{
                Domain = $domainName; Name = $c.Name; DNSHostName = $c.DNSHostName
                OperatingSystem = $(if ($c.OperatingSystem) { $c.OperatingSystem } else { '(none recorded)' })
                LastLogonDate = $c.LastLogonDate; DistinguishedName = $c.DistinguishedName
            })
        }
        if ($IncludeObjectLists) {
            foreach ($c in $comps) {
                $CompRows.Add([pscustomobject]@{
                    Domain = $domainName; Name = $c.Name; DNSHostName = $c.DNSHostName; Enabled = $c.Enabled
                    OperatingSystem = $c.OperatingSystem; OSVersion = $c.OperatingSystemVersion
                    IsDC = ($c.primaryGroupID -in 516, 521); LastLogonDate = $c.LastLogonDate
                    Created = $c.whenCreated; DistinguishedName = $c.DistinguishedName
                })
            }
        }
    }

    # Kerberos delegation
    Invoke-Collect 'Kerberos delegation' $domainName @('CW09', 'CW10') {
        $uncon = @(Get-ADObject -LDAPFilter '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))' -Properties sAMAccountName @a)
        $con = @(Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties sAMAccountName, 'msDS-AllowedToDelegateTo' @a)
        $rbcd = @()
        try { $rbcd = @(Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties sAMAccountName @a) } catch { }
        $limited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($o in @($con + $rbcd)) { [void]$limited.Add($o.DistinguishedName) }
        Add-Count 'CW09' $uncon.Count
        Add-Count 'CW10' $limited.Count
        foreach ($o in $uncon) {
            $DelegRows.Add([pscustomobject]@{ Domain = $domainName; Account = $o.sAMAccountName; ObjectClass = $o.ObjectClass; Delegation = 'Unconstrained'; Targets = ''; DistinguishedName = $o.DistinguishedName })
        }
        foreach ($o in $con) {
            $DelegRows.Add([pscustomobject]@{ Domain = $domainName; Account = $o.sAMAccountName; ObjectClass = $o.ObjectClass; Delegation = 'Constrained'; Targets = (@($o.'msDS-AllowedToDelegateTo') -join '; '); DistinguishedName = $o.DistinguishedName })
        }
        foreach ($o in $rbcd) {
            $DelegRows.Add([pscustomobject]@{ Domain = $domainName; Account = $o.sAMAccountName; ObjectClass = $o.ObjectClass; Delegation = 'Resource-based'; Targets = ''; DistinguishedName = $o.DistinguishedName })
        }
    }

    # OUs and GPO links
    Invoke-Collect 'OUs' $domainName @('GP01', 'GP02', 'GP04') {
        $ous = @(Get-ADOrganizationalUnit -Filter * -Properties gPLink, gPOptions @a)
        Add-Count 'GP01' $ous.Count
        Add-Count 'GP02' (@($ous | Where-Object { $_.gPOptions -eq 1 }).Count)
        foreach ($ou in $ous) { Add-GpLinks $ou.gPLink }
        $rootObj = Get-ADObject -Identity $domainDn -Properties gPLink @a
        Add-GpLinks $rootObj.gPLink
        $row.OUs = $ous.Count
    }

    # GPOs
    Invoke-Collect 'GPOs' $domainName @('GP03', 'GP04') {
        $flagMap = @{ 0 = 'Enabled'; 1 = 'User settings disabled'; 2 = 'Computer settings disabled'; 3 = 'All settings disabled' }
        $gpos = @(Get-ADObject -SearchBase "CN=Policies,CN=System,$domainDn" -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, whenCreated, whenChanged, flags, gPCWQLFilter @a)
        Add-Count 'GP03' $gpos.Count
        $row.GPOs = $gpos.Count
        foreach ($g in $gpos) {
            $GpoRows.Add([pscustomobject]@{
                Domain = $domainName; DisplayName = $g.displayName; Guid = $g.Name
                Status = $flagMap[[int]$g.flags]; HasWmiFilter = [bool]$g.gPCWQLFilter
                Created = $g.whenCreated; Modified = $g.whenChanged; Linked = $null
            })
        }
    }

    # Fine-grained password policies (needs rights to read the PSO container)
    Invoke-Collect 'Fine-grained password policies' $domainName @('GP05') {
        $psos = @(Get-ADFineGrainedPasswordPolicy -Filter * @a)
        Add-Count 'GP05' $psos.Count
        foreach ($p in $psos) {
            $FgppRows.Add([pscustomobject]@{
                Domain = $domainName; Name = $p.Name; Precedence = $p.Precedence; MinPasswordLength = $p.MinPasswordLength
                MaxPasswordAgeDays = [int]$p.MaxPasswordAge.TotalDays; LockoutThreshold = $p.LockoutThreshold
                AppliesTo = ((@($p.AppliesTo) | ForEach-Object { Get-CnFromDn $_ }) -join '; ')
            })
        }
    }

    # DNS zones stored in AD
    Invoke-Collect 'DNS zones (AD)' $domainName @('IS01') {
        $partitions = @("DC=DomainDnsZones,$domainDn", "CN=MicrosoftDNS,CN=System,$domainDn")
        if ($domainName -eq $forest.RootDomain) { $partitions += "DC=ForestDnsZones,$domainDn" }
        foreach ($p in $partitions) {
            if (-not (Test-ADPath $p $a)) { continue }
            foreach ($z in @(Get-ADObject -SearchBase $p -LDAPFilter '(objectClass=dnsZone)' @a)) {
                if ($z.Name -in 'RootDNSServers', '..TrustAnchors' -or $z.Name -like '..*') { continue }
                $AdZoneRows.Add([pscustomobject]@{ Zone = $z.Name; Partition = ($p -split ',')[0]; Domain = $domainName })
            }
        }
    }

    # DNS zones from the DNS server (gives zone type and forwarders)
    if ($HasDnsModule) {
        Invoke-Collect 'DNS server zones' "$domainName ($($d.PDCEmulator))" @() {
            $cim = if ($Credential) { New-CimSession -ComputerName $d.PDCEmulator -Credential $Credential } else { New-CimSession -ComputerName $d.PDCEmulator }
            try { $zones = @(Get-DnsServerZone -CimSession $cim) } finally { Remove-CimSession $cim }
            foreach ($z in $zones) {
                if ($z.IsAutoCreated -or $z.ZoneName -eq 'TrustAnchors') { continue }
                $DnsSrvRows.Add([pscustomobject]@{
                    Domain = $domainName; DnsServer = $d.PDCEmulator; Zone = $z.ZoneName; ZoneType = [string]$z.ZoneType
                    IsDsIntegrated = $z.IsDsIntegrated; ReplicationScope = [string]$z.ReplicationScope
                    MasterServers = (@($z.MasterServers) | ForEach-Object { [string]$_ }) -join '; '
                })
            }
            $script:DnsServerCollected = $true
        }
    }

    # Domain-based DFS namespaces
    Invoke-Collect 'DFS namespaces' $domainName @('IS05') {
        $dfsBase = "CN=Dfs-Configuration,CN=System,$domainDn"
        if (Test-ADPath $dfsBase $a) {
            Add-Count 'IS05' (@(Get-ADObject -SearchBase $dfsBase -LDAPFilter '(|(objectClass=fTDfs)(objectClass=msDFS-Namespacev2))' @a).Count)
        }
    }

    # Published printers
    Invoke-Collect 'Printers' $domainName @('IS06') {
        Add-Count 'IS06' (@(Get-ADObject -LDAPFilter '(objectClass=printQueue)' @a).Count)
    }

    # ConfigMgr management points
    Invoke-Collect 'ConfigMgr' $domainName @('IS07') {
        $smBase = "CN=System Management,CN=System,$domainDn"
        if (Test-ADPath $smBase $a) {
            Add-Count 'IS07' (@(Get-ADObject -SearchBase $smBase -LDAPFilter '(objectClass=mSSMSManagementPoint)' @a).Count)
        }
    }

    # Exchange recipients
    Invoke-Collect 'Mail-enabled objects' $domainName @('EX06') {
        Add-Count 'EX06' (@(Get-ADObject -LDAPFilter '(proxyAddresses=*)' @a).Count)
    }
    if ($script:HasExchangeSchema) {
        Invoke-Collect 'Exchange mailboxes' $domainName @('EX04', 'EX05') {
            Add-Count 'EX04' (@(Get-ADObject -LDAPFilter '(homeMDB=*)' @a).Count)
            $remote = '(|(msExchRecipientTypeDetails=2147483648)(msExchRecipientTypeDetails=8589934592)(msExchRecipientTypeDetails=17179869184)(msExchRecipientTypeDetails=34359738368))'
            Add-Count 'EX05' (@(Get-ADObject -LDAPFilter $remote @a).Count)
        }
    }

    # Entra Connect, Seamless SSO, AD FS
    Invoke-Collect 'Entra Connect' $domainName @('CL01', 'CL03') {
        $msol = @(Get-ADUser -LDAPFilter '(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*))' -Properties Description, whenCreated, LastLogonDate @a)
        $sso  = @(Get-ADComputer -LDAPFilter '(sAMAccountName=AZUREADSSOACC$)' -Properties whenCreated @a)
        Add-Count 'CL01' $msol.Count
        Add-Count 'CL03' $sso.Count
        foreach ($u in $msol) {
            $SyncRows.Add([pscustomobject]@{ Domain = $domainName; Account = $u.SamAccountName; Kind = 'Entra Connect connector'; Enabled = $u.Enabled; Created = $u.whenCreated; LastLogonDate = $u.LastLogonDate; Description = $u.Description })
        }
        foreach ($c in $sso) {
            $SyncRows.Add([pscustomobject]@{ Domain = $domainName; Account = $c.SamAccountName; Kind = 'Seamless SSO'; Enabled = $c.Enabled; Created = $c.whenCreated; LastLogonDate = $null; Description = '' })
        }
    }
    Invoke-Collect 'AD FS' $domainName @('CL05') {
        if (Test-ADPath "CN=ADFS,CN=Microsoft,CN=Program Data,$domainDn" $a) { $AdfsDomains.Add($domainName) }
    }

    $DomainRows.Add([pscustomobject]$row)
}
Write-Progress -Activity 'Forest inventory' -Completed

# ---------------------------------------------------------------------------
# Forest-wide results that need every domain
# ---------------------------------------------------------------------------
if ($DomainModes.Count -gt 0) {
    Set-Metric 'FD05' ([string]($DomainModes | Sort-Object { [int]$_ } | Select-Object -First 1))
}

foreach ($g in $GpoRows) { $g.Linked = $script:LinkedGpos.Contains($g.Guid) }
Set-Metric 'GP04' (@($GpoRows | Where-Object { -not $_.Linked }).Count)
if ($script:DnsServerCollected) {
    Set-Metric 'IS01' (@($DnsSrvRows | Where-Object { $_.IsDsIntegrated -and $_.ZoneType -ne 'Forwarder' } | Select-Object -ExpandProperty Zone -Unique).Count)
    Set-Metric 'IS02' (@($DnsSrvRows | Where-Object { $_.ZoneType -eq 'Forwarder' } | Select-Object -ExpandProperty Zone -Unique).Count)
}
else {
    Set-Metric 'IS01' (@($AdZoneRows | Select-Object -ExpandProperty Zone -Unique).Count)
    Set-Metric 'IS02' 'Not collected (needs DnsServer module)'
}

Set-Metric 'CL05' $(if ($AdfsDomains.Count -gt 0) { 'Yes (' + ($AdfsDomains -join '; ') + ')' } else { 'No' })

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
Export-Rows $DomainRows    'Domains.csv'
Export-Rows $DcRows        'DomainControllers.csv'
Export-Rows $TrustRows     'Trusts.csv'
Export-Rows $FspRows       'ForeignSecurityPrincipals.csv'
Export-Rows $PrivRows      'PrivilegedGroupMembers.csv'
Export-Rows $AdminCtRows   'AdminCountAccounts.csv'
Export-Rows $SvcRows       'ServiceAccounts.csv'
Export-Rows $SidRows       'SIDHistory.csv'
Export-Rows $ServerRows    'MemberServers.csv'
Export-Rows $OtherCompRows 'NonWindowsAndUnknownComputers.csv'
Export-Rows $DelegRows     'KerberosDelegation.csv'
Export-Rows $GpoRows       'GPOs.csv'
Export-Rows $FgppRows      'FineGrainedPasswordPolicies.csv'
Export-Rows $SyncRows      'CloudSyncAccounts.csv'
if ($script:DnsServerCollected) { Export-Rows $DnsSrvRows 'DNSZones.csv' } else { Export-Rows $AdZoneRows 'DNSZones.csv' }
if ($IncludeObjectLists) {
    Export-Rows $UserRows  'Users.csv'
    Export-Rows $GroupRows 'Groups.csv'
    Export-Rows $CompRows  'Computers.csv'
}

$summary = foreach ($def in $MetricDefinitions) {
    $id = $def[0]
    $value = if ($script:M.ContainsKey($id)) { $script:M[$id] } else { 'Not collected' }
    if ($script:FailedMetrics.Contains($id)) {
        $isNumber = $value -is [int] -or $value -is [long]
        $value = if ($isNumber -and $value -gt 0) { "Partial: $value" } else { 'Not collected' }
    }
    [pscustomobject]@{ ID = $id; Section = $def[1]; Metric = $def[2]; Value = $value }
}
$summary | Export-Csv -Path (Join-Path $script:OutDir '00_Summary.csv') -NoTypeInformation -Encoding UTF8
Export-Rows $script:Errors 'Errors.csv'

Write-Host ''
Write-Host ('Inventory of {0} written to {1}' -f $forest.Name, $script:OutDir) -ForegroundColor Green
if ($script:Errors.Count -gt 0) {
    Write-Host ('{0} item(s) could not be read; see Errors.csv. Affected metrics show "Not collected" or "Partial".' -f $script:Errors.Count) -ForegroundColor Yellow
}
$summary | Format-Table ID, Metric, Value -AutoSize
