


$Subnets = Get-ADReplicationSubnet -Filter * | select Site, Name
$Subnets | ForEach-Object {
    $_ | Add-Member -MemberType NoteProperty -Name "SiteName" -Value (($_.site -split ",")[0] -replace "CN=", "")
    $_ | Add-Member -MemberType NoteProperty -Name "SubnetID" -Value ([IPAddress](($_.Name -split "/")[0]))
    $_ | Add-Member -MemberType NoteProperty -Name "MaskBits" -Value ([int](($_.Name -split "/")[1]))
    $_ | Add-Member -MemberType NoteProperty -Name "SubnetMask" -Value ([IPAddress]"$([system.convert]::ToInt64(("1"*$_.MaskBits).PadRight(32,"0"),2))")
}
 
#Find overlapping subnets 
 
$SubnetOverlaps = foreach ($Subnet in $Subnets) {
    $SmallSubnets = $Subnets | Where-Object { $_.MaskBits -gt $Subnet.MaskBits }
    foreach ($SmallSubnet in $SmallSubnets ) {
        if (($SmallSubnet.SubnetID.Address -band $Subnet.SubnetMask.Address) -eq $Subnet.SubnetID.Address){
            [PSCustomObject]@{
                Subnet            = $Subnet.Name
                OverlappingSubnet = $SmallSubnet.Name
                SubnetSite        = $Subnet.SiteName
                OverlappingSite   = $SmallSubnet.SiteName
                SiteCollission    = $Subnet.SiteName -ne $SmallSubnet.SiteName
            }
        }
    }
}
$SubnetOverlaps | ogv