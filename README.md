# AuthlyX Rust SDK

Official Rust SDK and console example for AuthlyX V3 (3.0.0 beta).

Full documentation: https://docs.authlyx.dev

## Requirements

- Windows
- Rust 1.75 or newer

## Run the example

Put your app key and version in `src/main.rs`:

```rust
let app = match AuthlyX::new("YOUR_APP_KEY", "1.0.0").await {
```

Then run it:

```bat
cargo run --release
```

You can find your app key under your app's credentials in the [dashboard](https://dash.authlyx.dev).

## Add it to your own project

Copy `src/AuthlyX.rs` into your project, or add this repo as a path dependency. The dependencies it needs are listed in `Cargo.toml`.

```rust
use authlyx_sdk_v3::AuthlyX;

let app = AuthlyX::new("YOUR_APP_KEY", "1.0.0").await?;
let result = app.initialize().await?;
if !result.success {
    println!("{}", result.message);
}
```

Every call returns a `Result`. `?` handles SDK errors, and `success` tells you whether AuthlyX approved the request.

## Signing in

```rust
app.login("YOUR_USERNAME", "YOUR_PASSWORD").await?;
app.licenseLogin("YOUR_LICENSE_KEY").await?;
app.deviceLogin().await?;
```

Device login signs in the current Windows user without a form. The device has to be approved in your app first. See [Device login](https://docs.authlyx.dev/guides/device-login).

After signing in, the account details are in `userData`:

```rust
let user = app.userData();
let username = user["name"].as_str().unwrap_or_default();
let plan = user["plan"].as_str().unwrap_or_default();
let expiry = user["expiry"].as_str().unwrap_or_default();
```

Every method has its own page with examples under [SDK methods](https://docs.authlyx.dev/sdks/methods/login).

## Starting up and updates

`initialize()` returns one of these codes:

| Code | Success | Meaning |
| --- | --- | --- |
| `APP_INITIALIZED` | Yes | Connected. Continue to sign-in. |
| `OFFLINE_MODE` | Yes | No internet, but this PC has saved offline access. |
| `NETWORK_...` | No | No internet and nothing saved. Offer to try again. |
| `UPDATE_REQUIRED` | No | This version is older than the one set in your dashboard. |
| `VERSION_MISMATCH` | No | This version is newer than the dashboard version and is not allowed. |

On Windows the SDK shows update messages for you: an **Update required** or **Version not supported** box when this version is refused, and an **Update available** box once after sign-in when a newer release exists. Each one shows the release notes and offers to open the download page. Set versions and download links under your app's **Updates** settings in the [dashboard](https://dash.authlyx.dev).

To show your own screen instead, turn the box off:

```rust
let mut options = AuthlyX::defaults("YOUR_APP_KEY", "1.0.0")?;
options.update_prompt = false;
let app = AuthlyX::withOptions(options).await?;
```

The failed result's `update` data then has `version`, `notes` and `url`. More in [Updates](https://docs.authlyx.dev/guides/updates) and [Allowed Versions](https://docs.authlyx.dev/guides/allowed-versions).

## Offline access

Once someone is signed in, saving offline access stores a signed permit on that PC:

```rust
let saved = app.saveOfflineAccess().await?;
let available = app.hasOfflineAccess().await;
```

If they open your app later without internet, `initialize()` succeeds with the code `OFFLINE_MODE`, and they sign in with the same username and password or license key, and the SDK checks it against the saved permit. Each permit belongs to one app and one account, and signing out removes it. More in [Offline access](https://docs.authlyx.dev/guides/offline).

## Errors

`initialize()` reports a missing connection in its response. For other calls, an `Error` has a `code` and a `message` you can show to the user. When the server turns a request down you get a response with `success` set to false instead. All codes are listed in [Errors](https://docs.authlyx.dev/api-reference/errors).

## Coming from 2.4

V3 is a new SDK, not a drop-in update. Apps use an app key instead of the old owner ID, app name and secret, and the method names changed. Read [Move from V2 to V3](https://docs.authlyx.dev/api-reference/migration) before you switch.

## License

MIT. See `LICENSE.txt`.
