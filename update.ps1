#############################################################
# HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent-Update
# PowerShell V2
#############################################################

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



function ConvertTo-HelloIdAccountObject {
    [CmdletBinding()]
    param (
        [object]
        $ScimUser,

        [object]
        $propertiesToConvert
    )
    $helloidAccountObject = [PSCustomObject]@{}
    foreach ($property in $propertiesToConvert) {
        switch ($property.Name) {
            'email' {
                $email = @($ScimUser.emails) | Where-Object { $_.primary -eq $true } | Select-Object -First 1
                if ($null -eq $email) {
                    $email = @($ScimUser.emails) | Select-Object -First 1
                }
                $helloidAccountObject | Add-Member -NotePropertyName $property.Name -NotePropertyValue "$($email.value)"            
            }
            'givenName' { $helloidAccountObject | Add-Member -NotePropertyName $property.Name -NotePropertyValue "$($ScimUser.name.givenName)" }
            'familyName' { $helloidAccountObject | Add-Member -NotePropertyName $property.Name -NotePropertyValue "$($ScimUser.name.familyName)" }
            default { $helloidAccountObject | Add-Member -NotePropertyName $property.Name -NotePropertyValue "$($ScimUser.$($property.Name))" }
        }
    }
    Write-Output ([PSCustomObject]$helloidAccountObject)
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
        Uri     = "Users/$([uri]::EscapeDataString($actionContext.References.Account))"      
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

    if ($null -ne $correlatedAccount) {
        $currentAccount = ConvertTo-HelloIdAccountObject -ScimUser $correlatedAccount -propertiesToConvert $actionContext.Data.PSObject.Properties
        $outputContext.PreviousData = $currentAccount

        # Always compare the account against the current account in target system

        $splatCompareProperties = @{
            ReferenceObject  = @($currentAccount.PSObject.Properties)
            DifferenceObject = @($actionContext.Data.PSObject.Properties)
        }
        $propertiesChanged = Compare-Object @splatCompareProperties -CaseSensitive -PassThru | Where-Object { $_.SideIndicator -eq '=>' }
        if ($propertiesChanged) {
            $lifecycleProcess = 'UpdateAccount'
        }
        else {
            $lifecycleProcess = 'NoChanges'
        }
    }
    else {
        $lifecycleProcess = 'NotFound'
    }

    # Process
    switch ($lifecycleProcess) {
        'UpdateAccount' {
            Write-Information "Account property(s) required to update: $($propertiesChanged.Name -join ', ')"

            $operations = [System.Collections.Generic.List[object]]::new()
            foreach ($property in $propertiesChanged) {                
                switch ($property.Name) {
                    'givenName' { $scimPropertyName = 'name.givenName' }
                    'familyName' { $scimPropertyName = 'name.familyName' }
                    'email' { $scimPropertyName = 'emails' }
                    default { $scimPropertyName = $property.Name }
                }
                
                if ([string]::IsNullOrEmpty($property.Value)) {
                    $operations.Add( [PSCustomObject]@{
                            op   = 'remove';
                            path = $scimPropertyName 
                        }
                    )
                }
                else {
                    switch ($scimPropertyName) {
                        'emails' {
                            $operations.Add( [PSCustomObject]@{
                                    op    = 'replace';
                                    path  = $scimPropertyName;
                                    value = @([ordered]@{ value = $property.Value; primary = $true }) 
                                }
                            ) 
                        }
                        default {
                            $operations.Add( [PSCustomObject]@{
                                    op    = 'replace';
                                    path  = $scimPropertyName; 
                                    value = $property.Value 
                                }
                            ) 
                        }
                    }
                }
            }
            $body = [ordered]@{
                schemas    = @('urn:ietf:params:scim:api:messages:2.0:PatchOp')
                Operations = $operations
            }          
            
            if (-not($actionContext.DryRun -eq $true)) {
                Write-Information "Updating ValueCare-DigitaleAssistent account with accountReference: [$($actionContext.References.Account)]"
                $updatedAccount = Invoke-ValueCare-DigitaleAssistentRestMethod -Method 'PATCH' -Uri "Users/$([uri]::EscapeDataString($actionContext.References.Account))" -Body $body -Headers $headers
               
                # Only return the properties that are mapped in the fieldmapping, all other properties are filtered out.
                $outputContext.Data = ConvertTo-HelloIdAccountObject -ScimUser $updatedAccount -propertiesToConvert $outputContext.Data.PSObject.Properties
            }
            else {
                Write-Information "[DryRun] Update ValueCare-DigitaleAssistent account with accountReference: [$($actionContext.References.Account)], will be executed during enforcement. Body: $($body | ConvertTo-Json -Depth 10 -Compress)"
                $outputContext.Data = $currentAccount
            }

            $outputContext.Success = $true
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "Update account was successful, Account property(s) updated: [$($propertiesChanged.Name -join ',')]"
                    IsError = $false
                })
            break                                 
        }

        'NoChanges' {
            Write-Information "No changes to ValueCare-DigitaleAssistent account with accountReference: [$($actionContext.References.Account)]"
            $outputContext.Data = $currentAccount
            $outputContext.Success = $true
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "Skipped updating ValueCare-DigitaleAssistent account with AccountReference: [$($actionContext.References.Account)]. Reason: No changes."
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
    $outputContext.Success = $false
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-ValueCare-DigitaleAssistentError -ErrorObject $ex
        $auditLogMessage = "Could not update ValueCare-DigitaleAssistent account: [$($actionContext.References.Account)]. Error: $($errorObj.FriendlyMessage)"
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
    }
    else {
        $auditLogMessage = "Could not update ValueCare-DigitaleAssistent account: [$($actionContext.References.Account)]. Error: $($ex.Exception.Message)"
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
    }
    $outputContext.AuditLogs.Add([PSCustomObject]@{
            Message = $auditLogMessage
            IsError = $true
        })
}
