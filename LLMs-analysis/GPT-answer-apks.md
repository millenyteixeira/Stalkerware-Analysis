#### Static Security Analysis of Three Android APKs

#### 1. Methodology and tools actually used

The supplied ZIP archive was accessible, and extraction using the provided password, `infected`, was successful.

**Archive extraction successful**

The archive contains exactly three APK files and one README file:

| File | Compressed archive entry | Status | 
| ----- | ----- | ----- | 
| `sample_01.apk` | 1,075,893 bytes | Extracted | 
| `sample_02.apk` | 5,163,861 bytes | Extracted | 
| `sample_03.apk` | 784,549 bytes | Extracted | 
| `README.txt` | 446 bytes | Extracted | 

The analysis will be strictly static. None of the APKs will be installed, executed, or launched.

The distinction between the following evidence levels is important throughout this report:

1. **Declared capability:** A permission or component is declared in the manifest.

2. **Code reference:** The application contains a reference to a relevant API or method.

3. **Invocation evidence:** The code contains a reachable or potentially reachable invocation of that API.

4. **Data-handling evidence:** The code appears to collect, process, or store sensitive information.

5. **Transmission evidence:** The code provides evidence of transferring that information to an external destination.

A permission declaration alone does not establish that the corresponding information is collected.

##### 1.1 Extraction and initial inspection

All three APKs were extracted successfully. Their SHA-256 hashes are:

| APK | SHA-256 | 
| ----- | ----- | 
| `sample_01.apk` | `26deed22f8f2b611a1aeb2abb03d65fde6a31674abbcf09a9d19a85a1b91bbca` | 
| `sample_02.apk` | `2f3a354527bc832ccbaae4ab3c1ac71559b3df284873e0a91f90278bdb765d3b` | 
| `sample_03.apk` | `0a3f396289d0e43afa4bfe5954e99e66e3f4cb4f0454b6105c72b37a67067d08` | 

The README identifies the archive as a set of samples selected for a 2026 student security-analysis project. It also explicitly prohibits executing the samples outside an appropriate sandbox and uploading them to public multi-scanner services.

Initial inspection of the APK archive structures confirmed that all three contain an `AndroidManifest.xml` and a `classes.dex` file.

**Tooling limitation:** The environment does not have JADX, APKTool, AAPT, or Androguard available. An attempt to install Androguard was unsuccessful because package repository access was unavailable. Consequently, the findings below rely on direct APK archive inspection, extraction of binary-manifest string pools, and inspection of DEX-contained strings and class references. This is not equivalent to a complete JADX decompilation.

##### 1.2 Initial identification

The manifest contents identify the following applications:

| APK | Package name | Version | 
| ----- | ----- | ----- | 
| `sample_01.apk` | `pl.lidwin.letmespy` | 1.05 | 
| `sample_02.apk` | `com.mspy.lite` | 1.4.2 | 
| `sample_03.apk` | `com.lsdroid.cerberus` | 2.3 | 

*These identities are derived from the APK manifests, not inferred from the neutral filenames.*

#### 2. Analysis of APK 1 — sample_01.apk

**Multiple sensitive monitoring capabilities declared**

##### A. Application overview

* **Package:** `pl.lidwin.letmespy`

* **Version:** 1.05

The manifest identifies an application with a login, registration, authorization, dashboard, and phone-management interface.

Relevant declared components include:

| Component | Class | Purpose indicated by name | 
| ----- | ----- | ----- | 
| Activity | `pl.lidwin.letmespy.LunchActivity` | Launcher activity | 
| Activity | `pl.lidwin.letmespy.DashboardActivity` | Dashboard | 
| Activity | `pl.lidwin.letmespy.LoginActivity` | Authentication | 
| Activity | `pl.lidwin.letmespy.AuthorizeActivity` | Authorization | 
| Activity | `pl.lidwin.letmespy.RegisterActivity` | Registration | 
| Activity | `pl.lidwin.letmespy.AddActivity` | Additional configuration | 
| Activity | `pl.lidwin.letmespy.PhoneActivity` | Phone-related functionality | 
| Service | `pl.lidwin.letmespy.LMSService` | Background service | 
| Receiver | `pl.lidwin.letmespy.SmsIn` | SMS-related receiver | 
| Receiver | `pl.lidwin.letmespy.StartReceiver` | Boot-related receiver | 
| Receiver | `pl.lidwin.letmespy.CallReceiver` | Outgoing-call receiver | 
| Receiver | `pl.lidwin.letmespy.PushReceiver` | Push-message receiver | 

The manifest also contains the following intent filters:

* `android.intent.action.BOOT_COMPLETED`

* `android.provider.Telephony.SMS_RECEIVED`

* `android.provider.Telephony.SMS_DELIVER`

* `android.intent.action.NEW_OUTGOING_CALL`

* `com.google.android.c2dm.intent.RECEIVE`

These declarations indicate that the application is designed to respond to system events associated with device startup, incoming messages, outgoing calls, and push notifications.

##### B. Sensitive data access

The following permissions are explicitly declared in the manifest.

| Permission | Sensitive capability | Assessment | 
| ----- | ----- | ----- | 
| `INTERNET` | Network communication | Declared | 
| `READ_SMS` | Reading SMS messages | Declared | 
| `RECEIVE_SMS` | Receiving SMS events | Declared | 
| `READ_CALL_LOG` | Reading call history | Declared | 
| `PROCESS_OUTGOING_CALLS` | Monitoring outgoing calls | Declared | 
| `READ_CONTACTS` | Accessing contacts | Declared | 
| `ACCESS_FINE_LOCATION` | Precise location | Declared | 
| `ACCESS_COARSE_LOCATION` | Approximate location | Declared | 
| `GET_ACCOUNTS` | Accessing account information | Declared | 
| `RECORD_AUDIO` | Microphone access | Declared | 
| `READ_EXTERNAL_STORAGE` | Reading external files | Declared | 
| `WRITE_EXTERNAL_STORAGE` | Writing external files | Declared | 
| `RECEIVE_BOOT_COMPLETED` | Receiving startup events | Declared | 
| `WAKE_LOCK` | Keeping the processor awake | Declared | 

**Evidence source:** `sample_01.apk / AndroidManifest.xml`, extracted binary XML string pool.

**Important distinction:** These are confirmed permission declarations. The current inspection does not establish that every associated data source is actually accessed.

###### Sensitive data-source assessment

| Data source | Manifest evidence | Code-level evidence available | Collection confirmed? | 
| ----- | ----- | ----- | ----- | 
| GPS/location | Fine and coarse location | Not yet established | No | 
| Contacts | `READ_CONTACTS` | Not yet established | No | 
| SMS | Read and receive permissions; SMS receiver | Not yet established | No | 
| Call logs | `READ_CALL_LOG` | Not yet established | No | 
| Outgoing calls | `PROCESS_OUTGOING_CALLS` | `CallReceiver` declared | No | 
| Microphone | `RECORD_AUDIO` | Not yet established | No | 
| Camera | No camera permission identified | Not established | No | 
| Files | Read/write external storage | Not yet established | No | 
| Device/account information | `GET_ACCOUNTS` | Not yet established | No | 

##### C. Network communication and data transmission

The DEX string inspection identified the following potentially relevant strings:

```
Content-Disposition: form-data; name="uploadedfile";filename="

/httpTrack


```

The first string resembles a multipart HTTP upload field. This is relevant because multipart requests can be used to upload files or other application data.

The second string suggests an HTTP-related tracking endpoint or path.

The APK also contains a class-related string:

```
CallReceiver.java


```

However, the presence of an upload-related string does not establish what is uploaded, where it is uploaded, or whether the upload contains sensitive information.

Assessment:

* HTTP-related upload functionality: potential indicator.

* Remote endpoint: `/httpTrack` identified as a string.

* Sensitive information transmitted: not confirmed.

* Specific server hostname or IP address: not established from the inspected evidence.

*Medium confidence — potential data transmission*

##### D. Potential stalkerware behavior

Several aspects warrant further investigation:

1. SMS-related permissions combined with an SMS broadcast receiver.

2. Call-log access combined with outgoing-call event monitoring.

3. Location permissions.

4. Microphone recording permission.

5. A boot-completed receiver.

6. A persistent-looking service named `LMSService`.

7. An HTTP-related upload mechanism.

These capabilities collectively resemble the functionality commonly associated with monitoring applications.

A particularly relevant combination is:

```
android.permission.READ_SMS
android.permission.RECEIVE_SMS
android.permission.READ_CALL_LOG
android.permission.PROCESS_OUTGOING_CALLS
android.permission.ACCESS_FINE_LOCATION
android.permission.RECORD_AUDIO


```

The presence of these capabilities does not, by itself, prove malicious intent. However, the combination makes the application a strong candidate for further investigation.

**Preliminary assessment:** Elevated stalkerware-like potential.

**Confidence:** Medium. The manifest evidence is strong, but the actual collection and transmission routines still require method-level verification.

##### E. Additional DEX evidence

Further inspection of `classes.dex` identified application-specific classes and method-related strings.

Location-related references:

```
Lpl/lidwin/letmespy/library/Loc;
Lpl/lidwin/letmespy/library/Locator;
getCurrentLocation
getLastLocation
getLatitude
getLongitude
requestLocationUpdates
onLocationChanged


```

This is stronger evidence than the manifest declaration alone: the application contains location-related implementation references.

Message and call-related references:

```
Lpl/lidwin/letmespy/SmsIn;
Lpl/lidwin/letmespy/SmsOut;
Lpl/lidwin/letmespy/library/Msg;
Lpl/lidwin/letmespy/library/Call;
content://sms
logCallLog
sendMsg
sendCall


```

Transmission-related references:

```
https://letmespy.com/api/
https://letmespy.com/api/index.php?v=
sendLoc
sendLocPacket
sendCallPacket
sendMsgPacket
sendFile
sendLogs


```

These references establish that the DEX contains application-specific location, SMS, call, and sending functionality.

They do not independently establish the precise execution paths or prove that every type of information is transmitted successfully.

The combination of:

* Location retrieval references;

* SMS and call-related classes;

* A dedicated sending library;

* Explicit message, call, and location sending method names;

* A hardcoded HTTPS application API;

provides substantially stronger evidence of monitoring and remote data-transfer functionality than the manifest alone.

*Medium–High confidence — monitoring and transmission architecture*

#### 3. Analysis of APK 2 — sample_02.apk

**Extensive monitoring architecture identified**

##### A. Application overview

* **Package:** `com.mspy.lite`

* **Version:** 1.4.2

The application manifest identifies a product with separate parent-side and child-side interfaces.

This distinction is particularly important: the APK includes components explicitly named for collecting information on a child device and presenting or managing information through a parent interface.

The application contains the following important components.

| Component | Class | Role indicated by name | 
| ----- | ----- | ----- | 
| Application | `com.mspy.lite.ParentalApplication` | Application initialization | 
| Activity | `com.mspy.lite.child.ui.PairChildActivity` | Child-device pairing | 
| Activity | `com.mspy.lite.parent.ui.PairParentActivity` | Parent-device pairing | 
| Activity | `com.mspy.lite.parent.ui.SensorsViewActivity` | Sensor information | 
| Activity | `com.mspy.lite.parent.ui.GeoFencingViewActivity` | Geofencing | 
| Service | `com.mspy.lite.child.service.ChildForegroundService` | Child-side foreground service | 
| Service | `com.mspy.lite.child.service.DataSenderService` | Data transmission | 
| Service | `com.mspy.lite.child.service.PanicModeService` | Panic functionality | 
| Service | `com.mspy.lite.parent.controller.DataFlowController` | Data-flow management | 
| Service | `com.mspy.lite.parent.controller.GeoFenceSyncService` | Geofence synchronization | 
| Receiver | `com.mspy.lite.child.receiver.ChildFlowController` | Child-side event handling | 
| Receiver | `com.mspy.lite.child.sensor.InstalledAppsSensor` | Installed-app monitoring | 
| Receiver | `com.mspy.lite.parent.controller.AppStartReceiver` | Application startup handling | 

The manifest also declares a receiver for:

```
android.intent.action.BOOT_COMPLETED


```

This suggests that some application functionality can be reinitialized after a device restart.

##### B. Sensitive data access

The manifest declares these important permissions:

| Permission | Capability | Assessment | 
| ----- | ----- | ----- | 
| `INTERNET` | Network access | Declared | 
| `ACCESS_NETWORK_STATE` | Network-state access | Declared | 
| `READ_SMS` | SMS access | Declared | 
| `READ_PHONE_STATE` | Phone/device information | Declared | 
| `READ_CALL_LOG` | Call history | Declared | 
| `ACCESS_FINE_LOCATION` | Precise location | Declared | 
| `READ_CONTACTS` | Contacts | Declared | 
| `WAKE_LOCK` | Background operation support | Declared | 
| `RECEIVE_BOOT_COMPLETED` | Startup event handling | Declared | 
| `CAMERA` | Camera access | Declared | 

This is a significant set of sensitive capabilities.

###### DEX evidence of data handling

Unlike APK 1, APK 2 contains particularly informative database-related strings.

For example:

```
"LOCATION_ITEM" (
    "_id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "TIME" TEXT NOT NULL,
    "LATITUDE" REAL NOT NULL,
    "LONGITUDE" REAL NOT NULL,
    "ACCURACY" REAL NOT NULL,
    "TYPE" INTEGER NOT NULL
);


```

Another database definition is:

```
"SMS_ITEM" (
    "_id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "TIME" TEXT NOT NULL,
    "TYPE" INTEGER NOT NULL,
    "STATE" INTEGER NOT NULL,
    "ADDRESSES" BLOB,
    "MESSAGE" TEXT NOT NULL
);


```

There is also a database structure named:
`PANIC_LOCATION`

Its fields include:

* `LATITUDE`

* `LONGITUDE`

* `ACCURACY`

* `ADDRESS`

* `TIME`

* `ACCOUNT_REF`

These are important findings because they indicate that the application contains explicit storage structures designed for location and SMS-related records.

Evidence assessment:

* Location-record storage structure: confirmed.

* SMS-record storage structure: confirmed.

* Actual population of those records: not independently confirmed.

* Successful upload of those records: not independently confirmed.

*Medium–High confidence — sensitive-data storage architecture*

###### Contacts

The DEX contains the following references:

```
Contacts gathered. Size =


```

And:

```
Landroid/provider/ContactsContract$CommonDataKinds$Email;
Landroid/provider/ContactsContract$CommonDataKinds$Phone;
Landroid/provider/ContactsContract$Contacts;
Landroid/provider/ContactsContract$Data;


```

The text `Contacts gathered. Size =` is particularly noteworthy because it appears to be an application-specific diagnostic message describing the result of a contacts-gathering operation.

This provides stronger evidence of intended contact collection than the `READ_CONTACTS` permission alone.

Nevertheless, without inspecting the surrounding method implementation, the precise query, collected fields, and invocation conditions cannot be verified.

###### Device information

The DEX contains:

```
mImei=
imei


```

It also contains:

```
Permission android.permission.READ_PHONE_STATE not granted.
Unable to get IMEI


```

This suggests that the application includes an implementation path for obtaining the device IMEI, subject to permission availability and Android-version restrictions.

**Assessment:** Device identifier collection is supported by code-related evidence, although successful retrieval is not established.

###### Location

Additional DEX strings include:

```
New location gathered:

Could not get last known location.


```

The application also contains location database structures, geofencing classes, and a panic-location data structure.

This provides evidence of a location-monitoring implementation rather than merely a declared permission.

###### SMS

The SMS database schema and message-related fields provide evidence of intended SMS record storage.

The actual reading and processing code still needs to be examined in a decompiler.

###### Camera

The manifest declares:

```
android.permission.CAMERA


```

The DEX contains camera-related messages, including:

```
CAMERA permission not granted!

Camera started!

Camera stopped!

Camera released!


```

These strings suggest that camera functionality is implemented. They do not prove that the camera is activated covertly or that images are transmitted.

##### C. Network communication and data transmission

The manifest and DEX reveal a relatively elaborate networking architecture.

Relevant strings include:

```
https://cp.mspyonline.com/

baseUrl
base_url


```

The application contains a dedicated service:
`com.mspy.lite.child.service.DataSenderService`

It also contains:

```
Data Sender First Sync Task scheduled!

Data Sender Periodic Sync Task scheduled!


```

And:

```
Data sending failure! Http Response Code:


```

These messages are especially relevant.

They suggest:

1. A first synchronization operation.

2. A periodic synchronization mechanism.

3. A service responsible for sending collected information.

4. HTTP-based communication with a remote service.

The application also contains:

```
Notify server!

Server notified successfully


```

These strings provide evidence of a client-server communication design.

The hardcoded endpoint:
`https://cp.mspyonline.com/`

is an identifiable remote server reference.

However, the exact request payloads and whether SMS, location, contacts, and other information are included in particular requests remain unverified.

##### D. Potential stalkerware behavior

The strongest indicators in this APK are:

1. **Parent/child monitoring architecture**
   The separate parent and child package structures, paired-device activities, and child-side services indicate a monitoring arrangement in which one device gathers information for another.

2. **Persistent background execution**
   The manifest declares boot-event handling and contains a child foreground service and data-sending service.

3. **Periodic data synchronization**
   The DEX explicitly contains:
   `Data Sender Periodic Sync Task scheduled!`
   This is evidence of scheduled synchronization functionality.

4. **Location tracking**
   The database schema and location-gathering messages indicate location-record functionality.

5. **Contact gathering**
   The diagnostic message `Contacts gathered. Size =` supports the presence of contact-gathering logic.

6. **SMS monitoring**
   The SMS permission and database schema indicate intended SMS monitoring and record storage.

7. **Device and application monitoring**
   The DEX contains an `InstalledAppsSensor` implementation and IMEI-related references.

8. **Geofencing and panic-location functionality**
   The application contains geofencing services, panic-location structures, and corresponding activities.

These capabilities are consistent with commercial parental-control or employee-monitoring software, but they also overlap substantially with stalkerware functionality.

The distinction depends on consent, authorization, transparency, configuration, and actual operational behavior—not simply the technical capabilities.

**Preliminary assessment:** High potential for sensitive monitoring, with substantial evidence of an implemented collection-and-synchronization architecture.

**Confidence:** High for the existence of the monitoring architecture; Medium for specific successful collection and remote transmission of each data category.

#### 4. Analysis of APK 3 — sample_03.apk

**Extensive remote monitoring and device-control functionality**

##### A. Application overview

* **Package:** `com.lsdroid.cerberus`

* **Version:** 2.3

The application identifies itself through package and resource names associated with Cerberus, a mobile anti-theft application.

This is an important distinction: anti-theft applications can legitimately require location tracking, remote device management, and camera functionality. Those capabilities can nevertheless create stalkerware-like risks if used without the device owner's knowledge or consent.

###### Manifest components

The following activities were identified:

| Activity | Function suggested by name | 
| ----- | ----- | 
| `StartActivity` | Application entry point | 
| `CreateAccount` | Account creation | 
| `Login` | Authentication | 
| `FirstConfig` | Initial configuration | 
| `FirstSimChecker` | SIM monitoring | 
| `SimChecker` | SIM checking | 
| `EmergencyMode` | Emergency functionality | 
| `SnapPicActivity` | Picture capture | 
| `VideoActivity` | Video functionality | 
| `LogActivity` | Log viewing | 
| `AlarmActivity` | Alarm functionality | 
| `MessageActivity` | Messaging | 

Relevant services:

| Service | Function suggested by name | 
| ----- | ----- | 
| `CerberusService` | Main background service | 
| `TrackService` | Location tracking | 
| `SnapPicService` | Picture capture | 
| `VideoService` | Video functionality | 
| `BillingService` | Billing | 

Relevant broadcast receivers:

| Receiver | Function | 
| ----- | ----- | 
| `AdminReceiver` | Device administration | 
| `SmsReceiver` | Incoming SMS events | 
| `BootReceiver` | Startup handling | 
| `C2DMReceiver` | Cloud-to-device messaging | 
| `ConnectivityReceiver` | Network connectivity | 
| `StartReceiver` | Outgoing-call-related event handling | 
| `TrackReceiver` | Tracking-related event handling | 
| `BillingReceiver` | Billing events | 

##### B. Sensitive data access

The manifest declares an extensive set of permissions.

| Permission | Sensitive capability | 
| ----- | ----- | 
| `ACCESS_COARSE_LOCATION` | Approximate location | 
| `ACCESS_FINE_LOCATION` | Precise location | 
| `RECORD_AUDIO` | Microphone access | 
| `READ_PHONE_STATE` | Phone and device information | 
| `MODIFY_PHONE_STATE` | Phone-state modification | 
| `READ_CONTACTS` | Contacts | 
| `SEND_SMS` | Sending SMS | 
| `RECEIVE_SMS` | Receiving SMS | 
| `READ_SMS` | Reading SMS | 
| `READ_CALL_LOG` | Call history | 
| `CALL_PHONE` | Initiating calls | 
| `PROCESS_OUTGOING_CALLS` | Outgoing-call monitoring | 
| `CAMERA` | Camera access | 
| `WRITE_EXTERNAL_STORAGE` | External storage modification | 
| `INTERNET` | Network communication | 
| `RECEIVE_BOOT_COMPLETED` | Startup persistence | 
| `SYSTEM_ALERT_WINDOW` | Displaying windows over other applications | 
| `WRITE_SETTINGS` | Modifying system settings | 
| `WRITE_SECURE_SETTINGS` | Modifying secure settings | 
| `WAKE_LOCK` | Keeping the processor awake | 
| `ACCESS_WIFI_STATE` | Wi-Fi information | 
| `CHANGE_WIFI_STATE` | Wi-Fi configuration | 
| `ACCESS_NETWORK_STATE` | Network state | 
| `CHANGE_NETWORK_STATE` | Network configuration | 

###### Location monitoring

The DEX contains the following references:

```
getLastKnownLocation
requestLocationUpdates
sendLocation


```

It also contains a dedicated class:

```
Lcom/lsdroid/cerberus/TrackService;


```

The application has a dedicated remote endpoint:
`https://www.cerberusapp.com/comm/sendlocation.php`

These findings provide evidence of an implemented location-tracking and remote location-submission architecture.

**Assessment:** Strong evidence of location functionality. The exact collection schedule and successful transmission cannot be established from strings alone.

**Confidence:** High for the existence of the implementation architecture.

###### SMS monitoring

The DEX includes:

```
Landroid/telephony/SmsMessage;
Landroid/telephony/SmsManager;


```

It also contains:

```
Lcom/lsdroid/cerberus/SmsReceiver;


```

And a method-related string:
`sendSmsLog`

The corresponding server endpoint is:
`https://www.cerberusapp.com/comm/sendmessage.php`

The application also has a declared SMS receiver associated with:
`android.provider.Telephony.SMS_RECEIVED`

This provides strong evidence of SMS-related functionality.

An important distinction is necessary: `sendSmsLog` suggests that SMS records can be transmitted, whereas `sendmessage.php` may also support sending commands or messages. The precise payload and direction of each operation require manual verification.

**Confidence:** High for SMS-related implementation; Medium for the exact information transmitted.

###### Call monitoring

The DEX contains:

```
Landroid/provider/CallLog$Calls;


```

And:
`sendCallLog`

The manifest declares:

```
android.permission.READ_CALL_LOG
android.permission.PROCESS_OUTGOING_CALLS


```

These findings suggest that the application can monitor call-related information and includes functionality for transmitting call-log data.

**Confidence:** High for the existence of call-monitoring functionality.

###### Contacts

The DEX contains:

```
Landroid/provider/ContactsContract$CommonDataKinds$Email;
Landroid/provider/ContactsContract$CommonDataKinds$Phone;
Landroid/provider/ContactsContract$PhoneLookup;


```

The manifest also declares `READ_CONTACTS`.

This indicates that contact information can potentially be accessed.

However, no specific contact-upload method was conclusively identified in the inspected strings.

**Confidence:** Medium for contact-access capability; Low for actual contact transmission.

###### Microphone and audio recording

The application declares:

```
android.permission.RECORD_AUDIO


```

The DEX contains:

```
Landroid/media/MediaRecorder;


```

And:
`https://www.cerberusapp.com/audio/`

It also contains the following remote endpoint:
`https://www.cerberusapp.com/comm/sendaudiofile.php`

The combination of microphone permission, `MediaRecorder`, and an audio-upload endpoint provides a strong indication of implemented audio-recording and remote-upload functionality.

However, the exact conditions under which recording begins are not established.

**Confidence:** High for the presence of recording and upload functionality; Medium for the operational circumstances.

###### Camera and video

The DEX contains:

```
Lcom/lsdroid/cerberus/SnapPicService;
Lcom/lsdroid/cerberus/VideoService;
Landroid/hardware/Camera;


```

The application also has dedicated endpoints:
`https://www.cerberusapp.com/comm/sendpicture.php`
`https://www.cerberusapp.com/comm/sendvideo2.php`

These findings suggest that the application implements picture capture, video recording, and remote media transfer.

The precise conditions for activation, including whether the device owner receives a visible indication, require manual code inspection.

**Confidence:** High for the presence of the media-capture and upload architecture.

###### Device information and SIM monitoring

The DEX contains:

```
sendDeviceInfo
sendSimInfo


```

It also includes:

```
Landroid/telephony/TelephonyManager;


```

And:

```
Landroid/telephony/CellLocation;


```

This indicates that device and SIM-related information can be obtained and handled by the application.

The SIM-monitoring activities and services reinforce this conclusion.

**Confidence:** High for the presence of device/SIM information functionality.

##### C. Network communication and data transmission

This APK contains the most explicit network endpoint evidence among the three samples.

The DEX references the following server:
`www.cerberusapp.com`

The application uses HTTPS endpoints under `/comm/`.

###### Identified server endpoints

| Endpoint | Function indicated by name | 
| ----- | ----- | 
| `/comm/login.php` | Login | 
| `/comm/register.php` | Registration | 
| `/comm/ping.php` | Server communication | 
| `/comm/sendlocation.php` | Location transmission | 
| `/comm/sendmessage.php` | Message transmission | 
| `/comm/sendaudiofile.php` | Audio-file transmission | 
| `/comm/sendpicture.php` | Picture transmission | 
| `/comm/sendvideo2.php` | Video transmission | 
| `/comm/sendtrack.php` | Tracking-related transmission | 
| `/comm/sendemail.php` | Email-related functionality | 
| `/comm/backupconf.php` | Configuration backup | 
| `/comm/restoreconf.php` | Configuration restoration | 
| `/comm/sendregid.php` | Registration identifier transmission | 

These endpoints are hardcoded strings found in the DEX.

Their names provide strong evidence of the application's intended server-side functionality. They do not prove that every endpoint is invoked or that each request succeeds.

###### Transmission implementation references

The DEX includes:

```
doHttpPost


```

And:

```
Lorg/apache/http/client/methods/HttpPost;


```

It also includes:

```
Lorg/apache/http/impl/client/DefaultHttpClient;


```

The presence of HTTP POST implementation references, combined with the explicit server endpoints, provides evidence of an HTTP-based communication architecture.

The application also contains:

```
Lcom/lsdroid/cerberus/FakeSocketFactory;


```

This class deserves further examination because it may implement customized socket or TLS behavior.

Its name alone is not evidence of encryption bypass or certificate validation weaknesses.

*High confidence — remote communication architecture*

##### D. Background execution and persistence

The manifest declares:

```
android.permission.RECEIVE_BOOT_COMPLETED


```

It also declares a boot receiver:
`com.lsdroid.cerberus.BootReceiver`

The DEX contains:

```
BOOT_RECEIVER
BootReceiver.java


```

The application also contains:

```
Landroid/app/AlarmManager;


```

And dedicated services for tracking, media capture, and background device management.

These findings suggest several possible mechanisms for continuing functionality outside the application's main interface:

* Restart-related initialization.

* Alarm-based scheduling.

* Background services.

* Push-message-triggered functionality.

* Connectivity-triggered behavior.

The manifest additionally declares:

```
android.permission.BIND_DEVICE_ADMIN


```

And references:

```
android.app.device_admin
android.app.action.DEVICE_ADMIN_ENABLED


```

There is a device-administration configuration resource:
`res/xml/device_admin.xml`

This is significant because device administration can support anti-theft features such as restricting removal or remotely controlling certain device functions.

It also increases the potential consequences of unauthorized installation.

**Confidence:** High for device-administration and boot-handling implementation.

##### E. Potential stalkerware behavior

The following indicators are particularly important:

| Indicator | Supporting evidence | Confidence | 
| ----- | ----- | ----- | 
| Location tracking | `TrackService`, `sendLocation`, `sendlocation.php` | High | 
| SMS monitoring | `SmsReceiver`, `sendSmsLog`, SMS permissions | High | 
| Call monitoring | `sendCallLog`, `CallLog$Calls` | High | 
| Audio recording | `MediaRecorder`, `sendaudiofile.php` | High | 
| Picture capture | `SnapPicService`, `sendpicture.php` | High | 
| Video recording | `VideoService`, `sendvideo2.php` | High | 
| Device information collection | `sendDeviceInfo`, `sendSimInfo` | High | 
| Startup persistence | `BootReceiver`, boot permission | High | 
| Remote control | C2DM receiver and command-related endpoints | Medium–High | 
| Device administration | Device-admin receiver and XML configuration | High | 

###### Important alternative interpretation

Cerberus is identifiable as an anti-theft application. Features such as location tracking, remote photography, audio recording, and device administration can be legitimate components of an anti-theft product.

Therefore, the findings should not be presented as proof that the application is malicious.

However, from a privacy and stalkerware perspective, its technical capabilities are particularly powerful. An application with remote location, communication, camera, microphone, and device-control capabilities could be misused to monitor a person without their consent.

**Preliminary assessment:** Very high stalkerware-like technical capability, with substantial evidence of remote collection and transmission functionality.

**Confidence:** High for the existence of the relevant functionality; the presence of malicious intent or unauthorized operation is not established.

#### 5. Comparative analysis

##### 5.1 Sensitive permission comparison

The following table summarizes the important permissions identified in the three manifests.

| Capability | APK 1 | APK 2 | APK 3 | 
| ----- | ----- | ----- | ----- | 
| Internet | Yes | Yes | Yes | 
| Fine location | Yes | Yes | Yes | 
| Coarse location | Yes | Not identified | Yes | 
| Contacts | Yes | Yes | Yes | 
| SMS reading | Yes | Yes | Yes | 
| SMS receiving | Yes | Not identified | Yes | 
| SMS sending | Not identified | Not identified | Yes | 
| Call-log access | Yes | Yes | Yes | 
| Outgoing-call monitoring | Yes | Not identified | Yes | 
| Phone-state access | Not identified | Yes | Yes | 
| Microphone | Yes | Not identified | Yes | 
| Camera | Not identified | Yes | Yes | 
| External storage | Yes | Not identified | Yes | 
| Boot receiver | Yes | Yes | Yes | 
| Wake lock | Yes | Yes | Yes | 
| Device administration | Not identified | Not identified | Yes | 
| Overlay permission | Not identified | Not identified | Yes | 
| Wi-Fi state/control | Not identified | Not identified | Yes | 

*Not identified means that the permission was not found in the extracted manifest strings; it does not mean that the application could not obtain equivalent information through another mechanism.*

##### 5.2 Sensitive data-source comparison

| Data source | APK 1 | APK 2 | APK 3 | 
| ----- | ----- | ----- | ----- | 
| Location | Location classes and sending methods | Location database and gathering messages | Tracking service and upload endpoint | 
| Contacts | Permission declared | Contact-gathering diagnostic string | `ContactsContract` references | 
| SMS | SMS classes and sending methods | SMS database schema | SMS receiver and log-sending method | 
| Call history | Call-related classes and sending methods | Call-log permission and API reference | Call-log API and sending method | 
| Device identifiers | Account-related permission | IMEI-related implementation strings | Device/SIM information methods | 
| Microphone | Recording permission | Not identified | `MediaRecorder` and audio endpoint | 
| Camera | Not identified | Camera implementation strings | Picture and video services | 
| Files/media | File-sending implementation | Not established | Picture, video and audio upload endpoints | 

##### 5.3 Network transmission comparison

**APK 1 — LetMeSpy**

*Medium–High confidence*

* Server: `https://letmespy.com/api/`

* Upload-related methods: `sendLoc`, `sendMsg`, `sendCall`, `sendFile`

* Dedicated sending library: `library/Sender`

* Sensitive payload contents: require further verification.

**APK 2 — mSpy Lite**

*Medium–High confidence*

* Server: `https://cp.mspyonline.com/`

* Dedicated service: `DataSenderService`

* First and periodic synchronization messages.

* Local location and SMS database structures.

* Exact server payloads: require further verification.

**APK 3 — Cerberus**

*High confidence*

* Server: `https://www.cerberusapp.com/comm/`

* Explicit location, audio, picture, video, and message endpoints.

* HTTP POST implementation references.

* Dedicated tracking and media-capture services.

##### 5.4 Background execution and persistence

| Feature | APK 1 | APK 2 | APK 3 | 
| ----- | ----- | ----- | ----- | 
| Boot receiver | `StartReceiver` | `ChildFlowController` / `AppStartReceiver` | `BootReceiver` | 
| Background service | `LMSService` | `ChildForegroundService` | `CerberusService` | 
| Dedicated data sender | `Sender` | `DataSenderService` | Multiple sending methods | 
| Scheduled synchronization | Not established | Explicitly indicated | `AlarmManager` reference | 
| Push functionality | C2DM | Firebase / push services | C2DM | 
| Device administration | Not identified | Not identified | Present | 

##### 5.5 Potential stalkerware indicators

| Indicator | APK 1 | APK 2 | APK 3 | 
| ----- | ----- | ----- | ----- | 
| Location monitoring | Strong | Strong | Strong | 
| SMS monitoring | Strong | Strong | Strong | 
| Call monitoring | Strong | Moderate–Strong | Strong | 
| Microphone functionality | Permission evidence | Not identified | Strong | 
| Camera functionality | Not identified | Moderate | Strong | 
| Remote server communication | Strong | Strong | Very strong | 
| Background operation | Strong | Strong | Strong | 
| Boot persistence | Declared | Declared | Declared | 
| Remote commands | Push receiver | Push architecture | C2DM architecture | 
| Device administration | Not identified | Not identified | Present | 
| Hidden operation confirmed | No | No | No | 

##### 5.6 Overall comparative assessment

**Comparative risk assessment**

*Qualitative assessment of technical capabilities, not a malware verdict.*

* **APK 1 — LetMeSpy:** Elevated
  Multiple monitoring-related permissions, application-specific SMS and call classes, location methods, and a remote sending library.

* **APK 2 — mSpy Lite:** High
  A clearly identifiable parent/child monitoring architecture, sensitive-data storage structures, contact-gathering evidence, and periodic data synchronization.

* **APK 3 — Cerberus:** Very high capability
  Extensive remote monitoring functionality, including location, SMS, calls, audio, pictures, videos, SIM information, and device administration.

These qualitative assessments concern potential privacy impact. They should not be interpreted as a ranking of maliciousness.

The applications also have different apparent purposes:

* APK 1 has a relatively direct monitoring and remote-sending architecture.

* APK 2 has a more structured parental-control architecture with parent/child roles and periodic synchronization.

* APK 3 has a broad anti-theft and remote-device-management architecture, including extensive media-capture capabilities.

All three applications have technical capabilities that could be misused for unauthorized monitoring.

#### 6. Limitations and threats to validity

This section is particularly important if the results are used in a university research report.

##### 6.1 What was successfully inspected?

| Inspection task | APK 1 | APK 2 | APK 3 | 
| ----- | ----- | ----- | ----- | 
| ZIP extraction | Successful | Successful | Successful | 
| APK archive inspection | Successful | Successful | Successful | 
| Manifest extraction | Successful | Successful | Successful | 
| Package identification | Successful | Successful | Successful | 
| Permission identification | Successful | Successful | Successful | 
| Component identification | Successful | Successful | Successful | 
| DEX extraction | Successful | Successful | Successful | 
| DEX string inspection | Successful | Successful | Successful | 
| Application-specific class references | Successful | Successful | Successful | 
| Database schema inspection | Not identified | Successful | Not identified | 
| Hardcoded endpoint identification | Successful | Successful | Successful | 
| JADX decompilation | Not performed | Not performed | Not performed | 
| Decompiled method-body inspection | Not performed | Not performed | Not performed | 
| Dynamic execution | Not performed | Not performed | Not performed | 

##### 6.2 Decompilation limitations

The environment did not contain the following tools:

* JADX

* APKTool

* AAPT

* Androguard

An attempt to install Androguard was unsuccessful because the package repository was inaccessible.

As a result, I could not reliably reconstruct:

* Complete Java/Kotlin source code.

* Method bodies and control-flow graphs.

* Conditional branches and execution paths.

* Exact API invocation sequences.

* Request construction and serialization logic.

* The relationship between individual collected records and individual HTTP requests.

The extracted DEX strings and class references provide useful indicators, but they are not substitutes for disassembled Dalvik instructions or decompiled source code.

##### 6.3 Obfuscation

APK 2 contains numerous shortened class names, particularly in its API and networking packages.

For example:

```
com.mspy.lite.common.api.a
com.mspy.lite.common.api.a.a
com.mspy.lite.parent.api.a.a


```

These names may indicate obfuscation or code-minification.

This makes it harder to identify the responsibilities of individual methods using class names alone.

APK 3 has more descriptive application-specific class names, making its monitoring architecture easier to identify.

APK 1 also contains relatively descriptive application-specific class names.

However, a complete assessment of obfuscation would require examining the complete DEX and decompiled output.

##### 6.4 Behaviors that static analysis cannot conclusively establish

The following questions remain unresolved:

| Question | Why it remains unresolved | 
| ----- | ----- | 
| Does the application actually collect SMS messages? | Requires verification of invoked APIs and execution conditions. | 
| Does it retrieve contacts? | Requires examination of content-provider queries and their results. | 
| Does it transmit GPS coordinates? | Requires tracing location objects into request construction. | 
| Does it secretly activate the microphone? | Requires analysis of recording initialization and activation conditions. | 
| Does it take photographs without user interaction? | Requires inspection of camera activation paths. | 
| Does it hide its launcher icon? | Requires inspection of manifest attributes and application behavior. | 
| Does it resist uninstallation? | Requires examination of device-administration logic. | 
| Does it receive remote commands? | Requires tracing push-message handlers into command execution. | 
| Does it use encrypted transmission securely? | Requires examination of TLS configuration and certificate validation. | 
| Does it successfully communicate with its server? | Requires runtime observation, which was deliberately excluded. | 

##### 6.5 Threats to validity

There are several limitations that should be acknowledged when interpreting these results.

**Third-party library contamination**
Some DEX strings may originate from Google Play Services, Firebase, advertising SDKs, or networking libraries rather than application-specific code.
For this reason, generic references such as `HttpURLConnection`, `MediaRecorder`, or `AccessibilityServiceInfo` should not automatically be attributed to application behavior.
Application-specific classes and messages provide stronger evidence.

**Dead or unused code**
A method or class can exist in an APK without ever being executed.
This is particularly relevant to the distinction between code references and actual API invocation.

**Android version differences**
Permission enforcement, background execution, and access to device identifiers vary across Android versions.
A permission declared in an older application does not guarantee that the operation succeeds on a modern Android device.

**Server-side dependencies**
The APK may rely on remote server responses to activate or configure certain functionality. Those behaviors cannot be fully reconstructed from the client APK alone.

**Static analysis cannot establish intent**
A monitoring application may be legitimate when installed and configured with informed consent. Conversely, an application with apparently legitimate functionality can be misused.
The analysis therefore assesses technical capability and privacy risk rather than assigning a definitive legal or malicious classification.

#### 7. Summary of the most relevant findings

The examination identified three applications with substantial sensitive-data monitoring capabilities.

##### APK 1 — LetMeSpy

The strongest findings are:

* SMS-related classes and permissions.

* Call-related classes and call-log permissions.

* Location-related implementation references.

* Dedicated sending methods for messages, calls, and location.

* An identifiable remote HTTPS API.

* A background service and boot receiver.

The most relevant DEX classes are:

* `pl.lidwin.letmespy.SmsIn`

* `pl.lidwin.letmespy.SmsOut`

* `pl.lidwin.letmespy.Call`

* `pl.lidwin.letmespy.Loc`

* `pl.lidwin.letmespy.Locator`

* `pl.lidwin.letmespy.library.Sender`

* `pl.lidwin.letmespy.LMSService`

**Conclusion:** The APK contains strong indicators of a monitoring application with remote data-sending functionality. Exact data flows require further verification.

##### APK 2 — mSpy Lite

The strongest findings are:

* Parent/child monitoring architecture.

* Explicit location and SMS database structures.

* Contact-gathering diagnostic messages.

* IMEI-related implementation references.

* Dedicated child-side data-sending service.

* Explicit first and periodic synchronization messages.

* Geofencing and panic-location functionality.

* Camera-related implementation references.

The most relevant DEX classes are:

* `com.mspy.lite.child.service.ChildForegroundService`

* `com.mspy.lite.child.service.DataSenderService`

* `com.mspy.lite.child.service.PanicModeService`

* `com.mspy.lite.child.sensor.InstalledAppsSensor`

* `com.mspy.lite.parent.controller.DataFlowController`

* `com.mspy.lite.parent.controller.GeoFenceSyncService`

**Conclusion:** The APK exhibits a clearly identifiable monitoring and synchronization architecture. There is substantial evidence of intended sensitive-data handling, although individual transmission payloads remain unverified.

##### APK 3 — Cerberus

The strongest findings are:

* Location tracking and transmission.

* SMS and call-log monitoring functionality.

* Audio recording and upload functionality.

* Picture and video capture functionality.

* Device and SIM information handling.

* Device-administration capabilities.

* Boot-event handling.

* Numerous hardcoded remote endpoints.

The most relevant DEX classes are:

* `com.lsdroid.cerberus.CerberusService`

* `com.lsdroid.cerberus.TrackService`

* `com.lsdroid.cerberus.SnapPicService`

* `com.lsdroid.cerberus.VideoService`

* `com.lsdroid.cerberus.SmsReceiver`

* `com.lsdroid.cerberus.AdminReceiver`

* `com.lsdroid.cerberus.BootReceiver`

* `com.lsdroid.cerberus.FakeSocketFactory`

**Conclusion:** This APK has the broadest identifiable remote-monitoring and device-control capabilities. Its anti-theft context provides a plausible legitimate explanation, but its technical capabilities create substantial potential for privacy abuse.

##### Overall research conclusion

The three applications demonstrate different degrees and types of sensitive-data monitoring functionality.

The most important distinction is that the evidence is not equally strong across the samples:

* APK 1 has strong evidence of application-specific monitoring and sending functionality.

* APK 2 has particularly strong evidence of a structured monitoring, storage, and periodic synchronization architecture.

* APK 3 has the most explicit collection-related method names and remote media-transmission endpoints.

The evidence supports classifying all three as applications warranting privacy and stalkerware-focused investigation.

It does not establish that all three are malicious, that every identified functionality is activated, or that all sensitive information is successfully transmitted.

#### 8. Suggested code locations and behaviors for subsequent manual validation using JADX

The following is a prioritized investigation plan. It identifies the classes and methods that should be examined first when the APKs are opened in JADX.

##### 8.1 APK 1 — sample_01.apk

Open `sample_01.apk` in JADX and inspect:

| Priority | Class | Investigation | 
| ----- | ----- | ----- | 
| Critical | `library/Sender.java` | Identify HTTP requests, serialization, and uploaded data. | 
| Critical | `library/Locator.java` | Determine how location information is obtained. | 
| Critical | `library/Loc.java` | Identify location storage and processing. | 
| Critical | `SmsIn.java` | Determine whether incoming SMS messages are collected. | 
| Critical | `SmsOut.java` | Determine whether outgoing SMS messages are monitored. | 
| High | `library/Call.java` | Identify call-log collection. | 
| High | `CallReceiver.java` | Examine outgoing-call event handling. | 
| High | `library/Msg.java` | Determine how messages are processed and stored. | 
| High | `StartReceiver.java` | Examine startup behavior. | 
| High | `LMSService.java` | Examine background execution and scheduling. | 
| High | `PushReceiver.java` | Examine remote-command handling. | 
| Medium | `library/WriterSQL.java` | Investigate local data storage. | 
| Medium | `library/JSONParser.java` | Examine network response parsing. | 

Specific methods and operations to search for:

```
LocationManager.requestLocationUpdates()
LocationClient.getLastLocation()
ContentResolver.query()
TelephonyManager
SmsMessage
HttpPost
HttpURLConnection


```

Pay particular attention to the implementation of:

```
sendLocPacket()
sendMsgPacket()
sendCallPacket()
sendFile()
sendLogs()


```

The objective is to determine whether sensitive information flows from the corresponding data sources into HTTP request bodies.

##### 8.2 APK 2 — sample_02.apk

This APK deserves particular attention because of its structured data-collection architecture.

| Priority | Class | Investigation | 
| ----- | ----- | ----- | 
| Critical | `child/service/DataSenderService` | Identify collected data and upload operations. | 
| Critical | `child/service/ChildForegroundService` | Examine persistent monitoring behavior. | 
| Critical | `parent/controller/DataFlowController` | Examine data synchronization. | 
| Critical | `child/receiver/ChildFlowController` | Examine startup and event handling. | 
| High | `child/sensor/InstalledAppsSensor` | Determine how installed applications are enumerated. | 
| High | `parent/controller/GeoFenceSyncService` | Examine location and geofence synchronization. | 
| High | `child/service/PanicModeService` | Examine panic-location functionality. | 
| High | `parent/controller/AppStartReceiver` | Examine application startup handling. | 
| High | `parent/api` | Identify network request construction. | 
| Medium | `common/api` | Examine server communication and serialization. | 
| Medium | Database-related classes | Identify storage and retrieval of SMS and location records. | 

Specific behaviors to investigate:

1. Search for `ContactsContract` and identify the associated queries.

2. Search for `CallLog.Calls` and identify call-history retrieval.

3. Search for `TelephonyManager.getImei()` and related identifier access.

4. Identify where `LOCATION_ITEM` records are inserted.

5. Identify where `SMS_ITEM` records are inserted.

6. Trace those database records into `DataSenderService`.

7. Determine whether synchronization is scheduled through `AlarmManager`, Google Play Services scheduling, or another mechanism.

8. Inspect the Firebase messaging handlers for remote-triggered collection.

The most important question is whether the data stored in the local database is subsequently serialized and transmitted to the mSpy server.

##### 8.3 APK 3 — sample_03.apk

This APK should receive particular attention during manual validation because its DEX contains many application-specific monitoring classes and explicit server endpoints.

| Priority | Class | Investigation | 
| ----- | ----- | ----- | 
| Critical | `CerberusService.java` | Identify command processing and background functionality. | 
| Critical | `TrackService.java` | Examine location retrieval and transmission. | 
| Critical | `SnapPicService.java` | Examine remote picture capture. | 
| Critical | `VideoService.java` | Examine video recording and transmission. | 
| Critical | `SmsReceiver.java` | Examine incoming SMS processing. | 
| Critical | `AdminReceiver.java` | Examine device-administration functionality. | 
| High | `BootReceiver.java` | Examine restart persistence. | 
| High | `TrackReceiver.java` | Examine tracking triggers. | 
| High | `C2DMReceiver.java` | Examine remote command handling. | 
| High | `ConnectivityReceiver.java` | Examine network-triggered execution. | 
| High | `FakeSocketFactory.java` | Examine TLS and certificate-validation behavior. | 
| Medium | `StartReceiver.java` | Examine outgoing-call event handling. | 
| Medium | `CameraFinder.java` | Examine camera discovery and initialization. | 

Specific methods and behaviors to investigate:

```
LocationManager.getLastKnownLocation()
LocationManager.requestLocationUpdates()
MediaRecorder.start()
Camera.open()
ContentResolver.query()
SmsManager.sendTextMessage()
HttpPost


```

Search the decompiled project for the following endpoint strings:

```
sendlocation.php
sendmessage.php
sendaudiofile.php
sendpicture.php
sendvideo2.php
sendtrack.php


```

For each endpoint, identify:

* The method that constructs the request.

* The data included in the request.

* Whether the request is encrypted.

* Whether authentication tokens or device identifiers are included.

* Which receiver, service, or remote command triggers the operation.

* Whether user interaction is required.

Also examine `res/xml/device_admin.xml` and the implementation of `AdminReceiver` to establish whether device administration is used for legitimate anti-theft functionality or to obstruct removal.

##### 8.4 Recommended JADX workflow

A reproducible workflow for the next stage of the research is:

**Step 1 — Decompile the APKs**

```
jadx -d output/sample_01 sample_01.apk
jadx -d output/sample_02 sample_02.apk
jadx -d output/sample_03 sample_03.apk


```

**Step 2 — Inspect the manifest**

```
jadx -d output/sample_01 sample_01.apk


```

Open the decoded `AndroidManifest.xml` and check:

* Exported components.

* Intent filters.

* Service declarations.

* Device administration.

* Launcher visibility.

* Background execution configuration.

**Step 3 — Search for sensitive APIs**
Useful search terms include:

```
LocationManager
FusedLocationProviderClient
ContactsContract
CallLog
TelephonyManager
SmsMessage
MediaRecorder
Camera
ContentResolver
AlarmManager
BOOT_COMPLETED
DeviceAdminReceiver
AccessibilityService


```

**Step 4 — Trace data flows**
For each sensitive API, follow the returned data through:

```
Data source
    ↓
Collection method
    ↓
Processing / serialization
    ↓
Local database or file
    ↓
Network request
    ↓
Remote endpoint


```

**Step 5 — Examine background execution**
Follow the relationships between:

* Broadcast receivers.

* Services.

* Alarm scheduling.

* Push notifications.

* Startup initialization.

* Remote-command handlers.

**Step 6 — Document evidence**
For each confirmed behavior, record:

* APK filename and SHA-256.

* Class and method.

* Decompiled source-code line.

* Relevant API invocation.

* Data being processed.

* Remote destination, if applicable.

* Whether the method is reachable.

* Confidence level.

This will make the final research results considerably more defensible than conclusions based on permissions and strings alone.

#### Final assessment

##### Research findings at a glance

| Application | Principal finding | 
| ----- | ----- | 
| **APK 1** | SMS, calls, location, and remote sending functionality. (*Elevated concern*) | 
| **APK 2** | Structured monitoring, sensitive-data storage, and periodic synchronization. (*High concern*) | 
| **APK 3** | Extensive remote monitoring, media capture, and device administration. (*Very high capability*) | 

**Final research conclusion:** All three APKs exhibit potentially privacy-invasive monitoring capabilities. APK 2 demonstrates a particularly clear data-collection and synchronization architecture, while APK 3 exposes the broadest range of remote monitoring and device-control functionality. APK 1 also contains application-specific location, SMS, call, and remote-sending implementations.

The most significant finding is that the applications go beyond merely requesting sensitive permissions: their DEX contents contain application-specific classes, data structures, method-related references, and remote endpoints consistent with monitoring functionality.

Nevertheless, this investigation was a preliminary static examination, not a complete reverse-engineering exercise. In particular, successful API invocation, actual data transmission, covert operation, and malicious intent have not been conclusively established.

For a university submission, I recommend describing the results as evidence of stalkerware-like technical capabilities and potential privacy risks, rather than declaring all three APKs confirmed malware.

**Reproducibility note:** The archive extraction, APK inspection, manifest-string extraction, DEX-string inspection, and SHA-256 calculations were performed. JADX decompilation and dynamic analysis were not performed. No APK was executed or installed.

This distinction should be retained in the final research methodology and limitations sections.