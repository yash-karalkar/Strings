Strings - Android Challenge Write-up

Vulnerability Details

Tester Name: Yash Karalkar
Date of Discovery: 24/03/2026
Report Date: 24/03/2026
Application Name: Strings
Package Name: com.mobilehackinglab.challenge
Severity: High

Challenge Overview
The application is a simple Android app that displays 'Hello from C++' on launch. The flag is hidden within the app, and our task is to retrieve it by exploiting the app’s logic.  

Step 1: Static Analysis
The APK was decompiled using JADX. The AndroidManifest.xml revealed exported activities.
 
Key Findings:
- MainActivity (Launcher)
- Activity2 (Exported via deep link mhl://labs)



Activity2 performs multiple checks:
- Shared Preferences value must match today's date
- Intent action must be VIEW

 
- URI must contain Base64 encoded string for mhl_secret_1337
Step 2: Dynamic Analysis (Frida)
Frida was used to bypass logic and trigger Activity2.
Key Actions:
- Called KLOW() to set correct date
- Triggered Activity2 via deep link
Frida Script
Java.perform(function () {
    console.log("\n" + "=".repeat(60));
    console.log("[*] Starting Enhanced Exploit Script");
    console.log("=".repeat(60) + "\n");

    //---------------------------------------------LAUNCH ACTIVITY2 VIA INTENT------------------
    console.log("[*] Launching Activity2 via deep link intent...");
    
    // Method 1: Using Java to create and start intent
    setTimeout(function() {
        try {
            var Intent = Java.use("android.content.Intent");
            var Uri = Java.use("android.net.Uri");
            var context = Java.use("android.app.ActivityThread").currentApplication().getApplicationContext();
            
            var uri = Uri.parse("mhl://labs/bWhsX3NlY3JldF8xMzM3");
            var intent = Intent.$new("android.intent.action.VIEW", uri);
            intent.setClassName("com.mobilehackinglab.challenge", "com.mobilehackinglab.challenge.Activity2");
            intent.setFlags(268435456); // FLAG_ACTIVITY_NEW_TASK
            
            context.startActivity(intent);
            console.log("[+] Intent launched successfully!");
            console.log("[+] Deep link: mhl://labs/bWhsX3NlY3JldF8xMzM3\n");
        } catch(e) {
            console.log("[-] Failed to launch intent via Java: " + e.message);
            console.log("[*] Try running this ADB command manually:");
            console.log('adb shell am start -a android.intent.action.VIEW -d "mhl://labs/bWhsX3NlY3JldF8xMzM3" -n com.mobilehackinglab.challenge/.Activity2\n');
        }
    }, 500);

    //---------------------------------------------HOOK MAIN ACTIVITY FUNCTIONS------------------
    setTimeout(function () {
        console.log("[*] Searching for MainActivity...");
        Java.choose("com.mobilehackinglab.challenge.MainActivity", {
            onMatch: function (instance) {
                console.log("[+] Found MainActivity instance: " + instance);
                console.log("[*] Calling KLOW()...");
                instance.KLOW();
                console.log("[+] KLOW() called successfully.\n");
            },
            onComplete: function () {
                console.log("[*] MainActivity enumeration: Completed\n");
            }
        });
    }, 1000);

    //---------------------------------------------HOOK ACTIVITY2 FUNCTIONS WITH MORE DEBUGGING------------------
    setTimeout(function () {
        console.log("[*] Searching for Activity2...");
        
        // First, let's enumerate all activities to see what's available
        Java.enumerateLoadedClasses({
            onMatch: function(className) {
                if (className.includes("Activity")) {
                    console.log("[DEBUG] Found activity: " + className);
                }
            },
            onComplete: function() {
                console.log("[DEBUG] Class enumeration complete\n");
            }
        });
        
        Java.choose("com.mobilehackinglab.challenge.Activity2", {
            onMatch: function (instance) {
                console.log("[+] Found Activity2 instance: " + instance);
                
                // List all methods of Activity2
                console.log("[DEBUG] Activity2 methods:");
                var methods = instance.getClass().getDeclaredMethods();
                methods.forEach(function(method) {
                    console.log("  - " + method.getName());
                });
                
                // Try to call cd() if it exists
                try {
                    console.log("[*] Calling cd()...");
                    var cdResult = instance.cd();
                    console.log("[+] cd() result: " + cdResult);
                } catch (e) {
                    console.log("[-] cd() error: " + e.message);
                }
                
                // Try to call getflag() if it exists
                try {
                    console.log("[*] Calling getflag()...");
                    var flag = instance.getflag();
                    console.log("[+] getflag() result: " + flag);
                } catch (e) {
                    console.log("[-] getflag() error: " + e.message);
                }
                
                // Try to get intent data
                try {
                    var intent = instance.getIntent();
                    if (intent) {
                        var data = intent.getData();
                        if (data) {
                            console.log("[+] Intent data: " + data.toString());
                        }
                    }
                } catch(e) {
                    console.log("[-] Could not get intent data: " + e.message);
                }
                
                // Try alternative method names
                var possibleMethods = ["getFlag", "flag", "getFlagValue", "get_challenge_flag", "getSecret", "getChallenge"];
                possibleMethods.forEach(function(methodName) {
                    try {
                        var result = instance[methodName]();
                        console.log("[+] " + methodName + "() result: " + result);
                    } catch(e) {
                        // Method doesn't exist
                    }
                });
                
                console.log();
            },
            onComplete: function () {
                console.log("[*] Activity2 enumeration: Completed\n");
            }
        });
    }, 3000);

    //---------------------------------------------ENHANCED MEMORY SCAN FOR FLAG------------------
    setTimeout(function () {
        console.log("[*] Searching for libflag.so...");
        try {
            const module = Process.getModuleByName("libflag.so");
            
            if (module) {
                console.log("[+] Found module: " + module.name);
                console.log("[*] Base: " + module.base);
                console.log("[*] Size: " + module.size + " bytes");
                console.log("[*] Path: " + module.path);
                
                // Search for multiple patterns
                const patterns = [
                    { pattern: "4d 48 4c 7b", name: "MHL{" },           // "MHL{"
                    { pattern: "4d 48 4c 7b 49 4e", name: "MHL{IN" },   // "MHL{IN"
                    { pattern: "46 4c 41 47", name: "FLAG" },           // "FLAG"
                    { pattern: "66 6c 61 67", name: "flag" },           // "flag"
                    { pattern: "4d 48 4c", name: "MHL" }                // "MHL"
                ];
                
                let foundAnything = false;
                let flagFound = false;
                
                patterns.forEach(function(patternObj) {
                    console.log("\n[*] Searching for pattern: " + patternObj.name + " (" + patternObj.pattern + ")");
                    Memory.scan(module.base, module.size, patternObj.pattern, {
                        onMatch: function (address, size) {
                            foundAnything = true;
                            console.log("\n[!] MATCH FOUND for " + patternObj.name + " at: " + address);
                            console.log("[*] Offset: 0x" + address.sub(module.base).toString(16));
                            console.log("\n[*] Memory Dump (64 bytes):");
                            console.log(hexdump(address, { length: 64, header: true, ansi: false }));
                            
                            // Try to read string from this address
                            try {
                                const possibleFlag = Memory.readCString(address);
                                if (possibleFlag && possibleFlag.includes("MHL") && possibleFlag.includes("{")) {
                                    flagFound = true;
                                    console.log("\n" + "=".repeat(60));
                                    console.log("[🏁] FLAG FOUND: " + possibleFlag);
                                    console.log("=".repeat(60));
                                } else if (possibleFlag) {
                                    console.log("\n[*] String found: " + possibleFlag);
                                }
                            } catch(e) {
                                console.log("[*] Could not read string: " + e.message);
                            }
                        },
                        onComplete: function () {
                            console.log("[*] Pattern search complete for: " + patternObj.name);
                        }
                    });
                });
                
                // Also search the entire module as strings
                setTimeout(function() {
                    console.log("\n[*] Scanning entire module for readable strings...");
                    let stringCount = 0;
                    const minStringLength = 4;
                    
                    Memory.scan(module.base, module.size, "00", {
                        onMatch: function(address, size) {
                            try {
                                // Try to read a string at this address
                                const str = Memory.readCString(address);
                                if (str && str.length >= minStringLength && str.length < 100) {
                                    // Check if it contains printable characters
                                    if (/^[ -~]+$/.test(str)) {
                                        if (str.includes("MHL") && str.includes("{")) {
                                            console.log("\n" + "=".repeat(60));
                                            console.log("[🏁] FLAG FOUND IN STRING SCAN: " + str);
                                            console.log("=".repeat(60));
                                            flagFound = true;
                                            stringCount++;
                                        } else if (str.includes("MHL") || str.includes("flag") || str.includes("FLAG")) {
                                            console.log("[!] Interesting string at 0x" + address.sub(module.base).toString(16) + ": " + str);
                                            stringCount++;
                                        } else if (stringCount < 30) {
                                            console.log("[*] String at 0x" + address.sub(module.base).toString(16) + ": " + str);
                                            stringCount++;
                                        }
                                    }
                                }
                            } catch(e) {
                                // Not a valid string
                            }
                        },
                        onComplete: function() {
                            console.log("\n[*] String scan complete. Found " + stringCount + " strings.");
                            if (!flagFound) {
                                console.log("\n[-] Flag not found in memory scan.");
                                console.log("[*] Try interacting with the app manually to trigger flag loading.");
                            }
                        }
                    });
                }, 1000);
                
            } else {
                console.log("[-] Module not found: libflag.so");
            }
        } catch (e) {
            console.log("[-] Error accessing libflag.so: " + e.message);
        }
    }, 5000);
});

Output
============================================================
[*] Starting Enhanced Exploit Script
============================================================

[*] Launching Activity2 via deep link intent...
[+] Intent launched successfully!
[+] Deep link: mhl://labs/bWhsX3NlY3JldF8xMzM3

[*] Searching for MainActivity...
[+] Found MainActivity instance: com.mobilehackinglab.challenge.MainActivity@d63127d
[*] Calling KLOW()...
[+] KLOW() called successfully.

[*] MainActivity enumeration: Completed

[*] Searching for Activity2...
[DEBUG] Found activity: android.app.ActivityThread$ApplicationThread$1
[DEBUG] Found activity: android.telephony.ActivityStatsTechSpecificInfo
[DEBUG] Found activity: android.app.Application$ActivityLifecycleCallbacks
[DEBUG] Found activity: android.app.ActivityManager$RunningTaskInfo
[DEBUG] Found activity: android.app.IActivityClientController$Stub$Proxy
 [DEBUG] Found activity: android.app.ActivityThread$UpdateCompatibilityData
 [DEBUG] Found activity: androidx.activity.result.ActivityResultRegistry$2
[DEBUG] Found activity: androidx.activity.ComponentActivity
[DEBUG] Found activity: androidx.activity.result.ActivityResultRegistry$3
[DEBUG] Class enumeration complete
[+] Found Activity2 instance: com.mobilehackinglab.challenge.Activity2@cf42d06
[DEBUG] Activity2 methods:
  - cd
  - decrypt
  - getflag
  - onCreate
[*] Calling cd()...
[+] cd() result: 23/03/2026
[*] Calling getflag()...
[+] getflag() result: Success
[+] Intent data: mhl://labs/bWhsX3NlY3JldF8xMzM3

[*] Activity2 enumeration: Completed

[*] Searching for libflag.so...
[+] Found module: libflag.so
[*] Base: 0x7c6cdc6000
[*] Size: 20480 bytes
[*] Path: /data/app/~~Vp1IgBOlSi2n6YfV2MchXQ==/com.mobilehackinglab.challenge--kxOf_IwNaGylbfafHfivw==/base.apk!/lib/arm64-v8a/libflag.so

[*] Searching for pattern: MHL{ (4d 48 4c 7b)

[*] Searching for pattern: MHL{IN (4d 48 4c 7b 49 4e)

[*] Searching for pattern: FLAG (46 4c 41 47)

[*] Searching for pattern: flag (66 6c 61 67)

[*] Searching for pattern: MHL (4d 48 4c)

[!] MATCH FOUND for MHL{ at: 0x7c6cdca05c
[*] Offset: 0x405c

[*] Memory Dump (64 bytes):
             0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F  0123456789ABCDEF
7c6cdca05c  4d 48 4c 7b 49 4e 5f 54 48 45 5f 4d 45 4d 4f 52  MHL{IN_THE_MEMOR
7c6cdca06c  59 7d 00 00 00 00 00 00 00 00 00 00 00 00 00 00  Y}..............
7c6cdca07c  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
7c6cdca08c  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
[*] Could not read string: not a function
[*] Pattern search complete for: MHL{

[!] MATCH FOUND for MHL at: 0x7c6cdca05c
[*] Offset: 0x405c

[*] Memory Dump (64 bytes):
             0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F  0123456789ABCDEF
7c6cdca05c  4d 48 4c 7b 49 4e 5f 54 48 45 5f 4d 45 4d 4f 52  MHL{IN_THE_MEMOR
7c6cdca06c  59 7d 00 00 00 00 00 00 00 00 00 00 00 00 00 00  Y}..............
7c6cdca07c  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
7c6cdca08c  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
[*] Could not read string: not a function
[*] Pattern search complete for: MHL

[!] MATCH FOUND for flag at: 0x7c6cdc65d1
[*] Offset: 0x5d1

[*] Memory Dump (64 bytes):
             0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F  0123456789ABCDEF
7c6cdc65d1  66 6c 61 67 31 33 76 00 5f 5a 39 66 6c 61 67 5f  flag13v._Z9flag_
7c6cdc65e1  66 69 6c 6c 76 00 5f 5a 33 5a 47 53 69 00 5f 5a  fillv._Z3ZGSi._Z
7c6cdc65f1  33 74 79 79 69 69 00 5f 5a 34 61 73 64 73 69 00  3tyyii._Z4asdsi.
7c6cdc6601  5f 5a 35 66 6c 61 67 5f 69 69 00 5f 5a 32 78 31  _Z5flag_ii._Z2x1
[*] Could not read string: not a function

[!] MATCH FOUND for flag at: 0x7c6cdc65dc
[*] Offset: 0x5dc

[*] Pattern search complete for: MHL{IN

[!] MATCH FOUND for flag at: 0x7c6cdc6604
[*] Offset: 0x604

 [*] Pattern search complete for: flag

[*] Scanning entire module for readable strings...

[*] String scan complete. Found 0 strings.

[-] Flag not found in memory scan.
[*] Try interacting with the app manually to trigger flag loading.

Step 3: Memory Analysis
The flag was stored inside libflag.so. Memory scanning revealed the flag pattern MHL{...}.

Final Flag
MHL{IN_THE_MEMORY}

Conclusion
This challenge effectively demonstrated the power of combining both static and dynamic analysis techniques in Android reverse engineering. Through static analysis using JADX, we identified critical application components such as exported activities, deep link handling, and validation logic involving shared preferences and encoded data.
However, static analysis alone was not sufficient to fully extract the flag. By leveraging dynamic instrumentation with Frida, we were able to bypass runtime checks, invoke internal methods like KLOW(), and trigger Activity2 with the required conditions. This highlighted how runtime manipulation can overcome protections that appear secure during code review.
Furthermore, memory analysis of the native library (libflag.so) showcased the importance of inspecting native components, as sensitive data like flags are often stored outside Java layers to avoid easy detection. Using memory scanning techniques, we successfully identified the flag pattern in memory.
Overall, this challenge reinforced key concepts:
•	Misconfigured exported components can introduce serious vulnerabilities
•	Deep links must be securely validated
•	Sensitive data should never be stored insecurely, even in native code
•	Dynamic analysis tools like Frida are extremely powerful for bypassing application logic
By combining these approaches, we were able to successfully exploit the application and retrieve the hidden flag, demonstrating a real-world mobile application security testing workflow.
