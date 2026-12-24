#############################################################
# HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent-Create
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

function ConvertTo-ScimUser {
    [CmdletBinding()]
    param (
        [object]
        $Account
    )
    $scimUser = [PSCustomObject]@{
        schemas = @('urn:ietf:params:scim:schemas:core:2.0:User')
        emails  = @()
        name    = [ordered]@{                  
            familyName = "$($Account.FamilyName)"
            givenName  = "$($Account.GivenName)"
        }
    }
    foreach ($property in $Account.PSObject.Properties) {
        switch ($property.Name) {
            'email' {
                if (-not [string]::IsNullOrEmpty($property.Value)) {
                    $scimUser.emails = @([PSCustomObject]@{ value = $property.Value; primary = $true })             
                }continue 
            }
            'givenName' { continue }
            'familyName' { continue }
        
            default {       
                $scimUser | Add-Member -MemberType NoteProperty -Name $property.Name -Value $property.Value -Force        
            }
        }
    }
    Write-Output $scimUser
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
    # Initial Assignments
    $outputContext.AccountReference = 'Currently not available'

    $headers = @{
        Authorization = "Bearer $(Get-AccessToken)"
        Accept        = 'application/scim+json'
    }

    # Validate correlation configuration
    if ($actionContext.CorrelationConfiguration.Enabled) {
        $correlationField = $actionContext.CorrelationConfiguration.AccountField
        $correlationValue = $actionContext.CorrelationConfiguration.PersonFieldValue

        if ([string]::IsNullOrEmpty($($correlationField))) {
            throw 'Correlation is enabled but not configured correctly'
        }
        if ([string]::IsNullOrEmpty($($correlationValue))) {
            throw 'Correlation is enabled but [accountFieldValue] is empty. Please make sure it is correctly mapped'
        }

        # Determine if a user needs to be [created] or [correlated]
        Write-Information "Verifying if a ValueCare-DigitaleAssistent account exists where $correlationField is: [$correlationValue]"     
        $filter = "$($correlationField) eq `"$($correlationValue)`""
        $response = Invoke-ValueCare-DigitaleAssistentRestMethod -Method 'GET' -Uri "Users?filter=$([uri]::EscapeDataString($filter))" -Headers $headers
        $correlatedAccount = [array]$response.Resources
    }

    if ($correlatedAccount.Count -eq 0) {
        $lifecycleProcess = 'CreateAccount'
    }
    elseif ($correlatedAccount.Count -eq 1 -and $response.totalResults -le 1) {
        $lifecycleProcess = 'CorrelateAccount'
    }
    else {
        $lifecycleProcess = 'MultipleFound'
    }

    # Process
    switch ($lifecycleProcess) {
        'CreateAccount' {
            $skimuUser = ConvertTo-ScimUser -Account $actionContext.Data
            # Accounts are always created disabled. Access to the application is controlled by the SSO, not by this attribute.
            $skimuUser | Add-Member -MemberType NoteProperty -Name 'active' -Value $false -Force

            if (-not($actionContext.DryRun -eq $true)) {
                Write-Information 'Creating and correlating ValueCare-DigitaleAssistent account'
                $createdAccount = Invoke-ValueCare-DigitaleAssistentRestMethod -Method 'POST' -Uri 'Users' -Body $skimuUser -Headers $headers

                # Only return the properties that are mapped in the fieldmapping, all other properties are filtered out.
                $outputContext.Data = ConvertTo-HelloIDAccountObject -ScimUser $createdAccount -propertiesToConvert $outputContext.Data.PSObject.Properties
                $outputContext.AccountReference = $createdAccount.id
            }
            else {
                Write-Information "[DryRun] Create and correlate ValueCare-DigitaleAssistent account, will be executed during enforcement. Body: $($skimuUser | ConvertTo-Json -Depth 10 -Compress)"
            }
            $auditLogMessage = "Create account was successful. AccountReference is: [$($outputContext.AccountReference)]"
            break
        }

        'CorrelateAccount' {
            Write-Information 'Correlating ValueCare-DigitaleAssistent account'
            $correlatedAccount = $correlatedAccount[0]

            # Only return the properties that are mapped in the fieldmapping, all other properties are filtered out.
            $outputContext.Data = ConvertTo-HelloIDAccountObject -ScimUser $correlatedAccount -propertiesToConvert $outputContext.Data.PSObject.Properties
            $outputContext.AccountReference = $correlatedAccount.id
            $outputContext.AccountCorrelated = $true
            $auditLogMessage = "Correlated account: [$($outputContext.AccountReference)] on field: [$($correlationField)] with value: [$($correlationValue)]"
            break
        }

        'MultipleFound' {
            throw "Multiple accounts found for person where $correlationField is: [$correlationValue]"
        }
    }

    $outputContext.success = $true
    $outputContext.AuditLogs.Add([PSCustomObject]@{
            Action  = $lifecycleProcess
            Message = $auditLogMessage
            IsError = $false
        })
}
catch {
    $outputContext.success = $false
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-ValueCare-DigitaleAssistentError -ErrorObject $ex
        $auditLogMessage = "Could not create or correlate ValueCare-DigitaleAssistent account. Error: $($errorObj.FriendlyMessage)"
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
    }
    else {
        $auditLogMessage = "Could not create or correlate ValueCare-DigitaleAssistent account. Error: $($ex.Exception.Message)"
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
    }
    $outputContext.AuditLogs.Add([PSCustomObject]@{
            Message = $auditLogMessage
            IsError = $true
        })
}
