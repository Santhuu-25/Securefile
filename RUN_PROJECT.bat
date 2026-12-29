@echo off
setlocal enabledelayedexpansion
title Secure Java File - Build and Launch

echo ========================================================
echo   SECURE JAVA FILE - Encryption and Decryption Utility
echo ========================================================
echo.

cd /d "%~dp0"

where javac >nul 2>&1
if errorlevel 1 (
    echo [ERROR] JDK compiler ^(javac^) was not found in your PATH.
    echo Please install JDK 17 or later from https://adoptium.net/
    echo and ensure the JDK "bin" folder is added to your PATH.
    echo.
    pause
    exit /b 1
)

where java >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Java runtime ^(java^) was not found in your PATH.
    echo Please install JDK 17 or later from https://adoptium.net/
    echo.
    pause
    exit /b 1
)

echo [1/3] Checking Java version...
java -version
echo.

if not exist "out" (
    mkdir "out"
)

echo [2/3] Compiling Java source files...
javac -encoding UTF-8 -d out src\*.java
if errorlevel 1 (
    echo.
    echo [ERROR] Compilation failed. Please review the errors above.
    echo.
    pause
    exit /b 1
)

echo [3/3] Launching Secure Java File...
echo.
start "" javaw -cp out SecureJavaFile
if errorlevel 1 (
    java -cp out SecureJavaFile
)

exit /b 0
