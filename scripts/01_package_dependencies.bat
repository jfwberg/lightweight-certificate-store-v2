REM --------------------------------------------------------
REM MANGED DEPENDENCIES                                    -
REM --------------------------------------------------------
rem Lightweight - Apex Unit Test Util v2@2.5.0-2
sf package install --wait 30 --security-type AllUsers --package "04tP3000000rUmLIAU"

REM --------------------------------------------------------
REM                  ASSIGN PERMISSION SETS                -
REM --------------------------------------------------------
REM DEPENDENCIES
sf org assign permset --name "Lightweight_Apex_Unit_Test_Util_v2"