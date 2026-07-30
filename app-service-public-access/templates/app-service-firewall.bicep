targetScope = 'resourceGroup'

@description('Existing App Service name.')
param appName string

@description('Existing deployment slot name. Leave empty for the production site.')
param slotName string = ''

@description('Current access restrictions plus reviewed candidate IP rules.')
param ipSecurityRestrictions array

resource siteWebConfig 'Microsoft.Web/sites/config@2023-12-01' = if (empty(slotName)) {
  name: '${appName}/web'
  properties: {
    ipSecurityRestrictions: ipSecurityRestrictions
    ipSecurityRestrictionsDefaultAction: 'Deny'
  }
}

resource slotWebConfig 'Microsoft.Web/sites/slots/config@2023-12-01' = if (!empty(slotName)) {
  name: '${appName}/${slotName}/web'
  properties: {
    ipSecurityRestrictions: ipSecurityRestrictions
    ipSecurityRestrictionsDefaultAction: 'Deny'
  }
}
