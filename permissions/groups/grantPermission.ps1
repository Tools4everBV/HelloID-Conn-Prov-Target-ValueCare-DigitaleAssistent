###############################################################################
# HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent-Permissions-Groups-Grant
# PowerShell V2
###############################################################################

# Enable TLS1.2
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12

#region functions
function Get-AccessToken {
    [CmdletBinding()]
    param ()
    try {
        $credentials = "$($actionContext.Configuration.ClientId):$($actionContext.Configuration.ClientSecret)"
        $splatTokenParams = @{
            Uri         = "$($actionContext.Configuration.BaseUrl.TrimEnd('/'))/protocol/openid-connect/token"
            Method      = 'POST'
            Headers     = @{
                Authorization = "Basic $([System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($credentials)))"
            }
            Body        = 'grant_type=client_credentials'
            ContentType = 'application/x-www-form-urlencoded'
        }
        $response = Invoke-RestMethod @splatTokenParams
        Write-Output $response.access_token
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Invoke-ValueCare-DigitaleAssistentRestMethod {
    [CmdletBinding()]
    param (
        [string]
        $Method,

        [string]
        $Uri,

        [object]
        $Body,

        [System.Collections.IDictionary]
        $Headers
    )
    try {
        $splatParams = @{
            Uri             = "$($actionContext.Configuration.BaseUrl.TrimEnd('/'))/scim/v2/$Uri"
            Method          = $Method
            Headers         = $Headers
            UseBasicParsing = $true
        }    
        # The body is sent and the response is read as UTF-8 bytes, so diacritics survive on Windows PowerShell 5.1 as well
        if ($null -ne $Body) {
            $splatParams['Body'] = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10))
            $splatParams['ContentType'] = 'application/scim+json'
        }
        $response = Invoke-WebRequest @splatParams
        $content = [System.Text.Encoding]::UTF8.GetString($response.RawContentStream.ToArray())
        if (-not [string]::IsNullOrWhiteSpace($content)) {
            Write-Output ($content | ConvertFrom-Json)
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}



function Resolve-ValueCare-DigitaleAssistentError {
    [CmdletBinding()]
    param (
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq 'System.Net.WebException') {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            # SCIM errors (RFC 7644) carry the message in 'detail'; Keycloak token errors in 'error_description'
            $errorDetailsObject = ($httpErrorObj.ErrorDetails | ConvertFrom-Json)
            if (-not [string]::IsNullOrEmpty($errorDetailsObject.detail)) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.detail
            }
            elseif (-not [string]::IsNullOrEmpty($errorDetailsObject.error_description)) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.error_description
            }
            else {
                $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
            }
        }
        catch {
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
            Write-Warning $_.Exception.Message
        }
        Write-Output $httpErrorObj
    }
}
#endregion

# Begin
try {
    # Verify if [accountReference] has a value
    if ([string]::IsNullOrEmpty($($actionContext.References.Account))) {
        throw 'The account reference could not be found'
    }

    $headers = @{
        Authorization = "Bearer $(Get-AccessToken)"
        Accept        = 'application/scim+json'
    }

    Write-Information 'Verifying if a ValueCare-DigitaleAssistent account exists'


    $splatGetUserParams = @{
        Uri     = "Users/$([uri]::EscapeDataString($actionContext.References.Account))?attributes=userName,groups"      
        Method  = 'GET'
        Headers = $headers      
    }
    $correlatedAccount = $null
    try {
        $correlatedAccount = Invoke-ValueCare-DigitaleAssistentRestMethod @splatGetUserParams
    }
    catch {
        if ([int]$_.Exception.Response.StatusCode -ne 404) {
            throw
        }
    }  
 
    # Verify if the permission is already assigned to the account
    $permissionAssigned = @($correlatedAccount.groups.value) -contains $actionContext.References.Permission.Reference

    if ($null -eq $correlatedAccount) {
        $lifecycleProcess = 'NotFound'
    }
    elseif ($permissionAssigned) {
        $lifecycleProcess = 'NoChanges'
    }
    else {
        $lifecycleProcess = 'GrantPermission'
    }

    # Process
    switch ($lifecycleProcess) {
        'GrantPermission' {
            $body = [ordered]@{
                schemas    = @('urn:ietf:params:scim:api:messages:2.0:PatchOp')
                Operations = @(
                    [ordered]@{
                        op    = 'add'
                        path  = 'members'
                        value = @(
                            [ordered]@{ value = $actionContext.References.Account }
                        )
                    }
                )
            }

            if (-not($actionContext.DryRun -eq $true)) {
                Write-Information "Granting ValueCare-DigitaleAssistent permission: [$($actionContext.PermissionDisplayName)] - [$($actionContext.References.Permission.Reference)]"
                $null = Invoke-ValueCare-DigitaleAssistentRestMethod -Method 'PATCH' -Uri "Groups/$([uri]::EscapeDataString($actionContext.References.Permission.Reference))" -Body $body -Headers $headers
            }
            else {
                Write-Information "[DryRun] Grant ValueCare-DigitaleAssistent permission: [$($actionContext.PermissionDisplayName)] - [$($actionContext.References.Permission.Reference)], will be executed during enforcement"
            }

            $outputContext.Success = $true
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "Grant permission [$($actionContext.PermissionDisplayName)] was successful"
                    IsError = $false
                })
            break
        }

        'NoChanges' {
            Write-Information "Permission: [$($actionContext.PermissionDisplayName)] is already assigned to ValueCare-DigitaleAssistent account: [$($actionContext.References.Account)]"
            $outputContext.Success = $true
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "Skipped granting permission [$($actionContext.PermissionDisplayName)]. Reason: Permission is already assigned."
                    IsError = $false
                })
            break
        }

        'NotFound' {
            Write-Information "ValueCare-DigitaleAssistent account: [$($actionContext.References.Account)] could not be found, indicating that it may have been deleted"
            $outputContext.Success = $false
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "ValueCare-DigitaleAssistent account: [$($actionContext.References.Account)] could not be found, indicating that it may have been deleted"
                    IsError = $true
                })
            break
        }
    }
}
catch {
    $outputContext.success = $false
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-ValueCare-DigitaleAssistentError -ErrorObject $ex
        $auditLogMessage = "Could not grant ValueCare-DigitaleAssistent permission [$($actionContext.PermissionDisplayName)] for account: [$($actionContext.References.Account)]. Error: $($errorObj.FriendlyMessage)"
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
    }
    else {
        $auditLogMessage = "Could not grant ValueCare-DigitaleAssistent permission [$($actionContext.PermissionDisplayName)] for account: [$($actionContext.References.Account)]. Error: $($ex.Exception.Message)"
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
    }
    $outputContext.AuditLogs.Add([PSCustomObject]@{
            Message = $auditLogMessage
            IsError = $true
        })
}
