#############################################################
# HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent-Import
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
function ConvertTo-HelloIdImportAccountObject {
    [CmdletBinding()]
    param (
        [object]
        $ScimUser,

        [string[]   ]
        $FieldsToConvert
    )
    $helloidAccountObject = [PSCustomObject]@{}
    foreach ($field in $FieldsToConvert) {
        switch ($field) {
            'email' {
                $email = @($ScimUser.emails) | Where-Object { $_.primary -eq $true } | Select-Object -First 1
                if ($null -eq $email) {
                    $email = @($ScimUser.emails) | Select-Object -First 1
                }
                $helloidAccountObject | Add-Member -NotePropertyName $field -NotePropertyValue "$($email.value)"            
            }
            'givenName' { $helloidAccountObject | Add-Member -NotePropertyName $field -NotePropertyValue "$($ScimUser.name.givenName)" }
            'familyName' { $helloidAccountObject | Add-Member -NotePropertyName $field -NotePropertyValue "$($ScimUser.name.familyName)" }
            default { $helloidAccountObject | Add-Member -NotePropertyName $field -NotePropertyValue "$($ScimUser.$($field))" }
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
    Write-Information 'Starting ValueCare-DigitaleAssistent account entitlement import'

    $headers = @{
        Authorization = "Bearer $(Get-AccessToken)"
        Accept        = 'application/scim+json'
    }

    $startIndex = 1
    $count = 100
    do {
        $response = Invoke-ValueCare-DigitaleAssistentRestMethod -Method 'GET' -Uri "Users?startIndex=$startIndex&count=$count" -Headers $headers
        $importedAccounts = [array]$response.Resources

        foreach ($importedAccount in $importedAccounts) {
            # Making sure only fieldMapping fields are imported
            $data = ConvertTo-HelloIdImportAccountObject -ScimUser $importedAccount -FieldsToConvert @($actionContext.ImportFields)

            # Make sure the displayName has a value
            $displayName = "$($importedAccount.name.formatted)".Trim()
            if ([string]::IsNullOrEmpty($displayName)) {
                $displayName = "$($importedAccount.name.givenName) $($importedAccount.name.familyName)".Trim()
            }
            if ([string]::IsNullOrEmpty($displayName)) {
                $displayName = "$($importedAccount.userName)"
            }
            if ([string]::IsNullOrEmpty($displayName)) {
                $displayName = "$($importedAccount.id)"
            }

            # Make sure the userName has a value
            $userName = "$($importedAccount.userName)"
            if ([string]::IsNullOrWhiteSpace($userName)) {
                $userName = "$($importedAccount.id)"
            }

            # Enabled is not taken from 'active': access to the application is controlled by the SSO, not by SCIM
            Write-Output @{
                AccountReference = $importedAccount.id
                DisplayName      = $displayName
                UserName         = $userName.Substring(0, [math]::Min($userName.Length, 100))
                Enabled          = $false
                Data             = $data
            }
        }
        $startIndex += $importedAccounts.Count
    } while ($importedAccounts.Count -gt 0 -and $startIndex -le $response.totalResults)

    Write-Information 'ValueCare-DigitaleAssistent account entitlement import completed'
}
catch {
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-ValueCare-DigitaleAssistentError -ErrorObject $ex
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
        Write-Error "Could not import ValueCare-DigitaleAssistent account entitlements. Error: $($errorObj.FriendlyMessage)"
    }
    else {
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
        Write-Error "Could not import ValueCare-DigitaleAssistent account entitlements. Error: $($ex.Exception.Message)"
    }
}
