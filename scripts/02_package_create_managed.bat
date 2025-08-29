REM *****************************
REM        PACKAGE CREATION   
REM *****************************

REM Package Create Config
SET devHub=devHubAlias
SET packageName=Lightweight - Certificate Store v2
SET packageDescription=An Apex Certificate Storage Solution that is managable through an API. The solution encrypts and binds public/private key pairs to a an Org Id. Keys are not visible to end user, cannot be (mass) exported and not be tranferred to different orgs.
SET packageType=Managed
SET packagePath=force-app/package
SET definitionFile=config/project-package-def.json

REM Package Config
SET packageId=0HoP300000000uTKAQ
SET packageVersionId=04tP3000001PufxIAC

REM Create package
sf package create --name "%packageName%" --description "%packageDescription%" --package-type "%packageType%" --path "%packagePath%" --target-dev-hub %devHub%

REM Create package version
sf package version create --package "%packageName%"  --target-dev-hub "%devHub%" --code-coverage --installation-key-bypass --wait 30 --definition-file "%definitionFile%"

REM Delete package
sf package:delete -p %packageId% --target-dev-hub %devHub% --no-prompt

REM Delete package version
sf package:version:delete -p %packageVersionId% --target-dev-hub %devHub% --no-prompt

REM Promote package version
sf package:version:promote -p %packageVersionId% --target-dev-hub %devHub% --no-prompt

REM /packaging/installPackage.apexp?p0=04tP3000001PufxIAC