use super::*;

/// `user:pass` in base64.
const AUTHORIZATION_OF_USER_PASS: &str = "Basic dXNlcjpwYXNz";

#[test]
fn credentials_are_the_basic_authorization_of_a_user_and_a_password() {
    let authorization = |user: &str, password: &str| {
        AuxRpcCredentials::from_user_and_password(user, password)
            .map(|credentials| credentials.authorization.as_str().to_owned())
    };
    assert_eq!(
        authorization("user", "pass"),
        Ok(AUTHORIZATION_OF_USER_PASS.to_owned())
    );
    // RFC 7617's example, and a password with a colon.
    assert_eq!(
        authorization("Aladdin", "open sesame"),
        Ok("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==".to_owned())
    );
    assert_eq!(
        authorization("user", "pa:ss"),
        Ok("Basic dXNlcjpwYTpzcw==".to_owned())
    );
    assert_eq!(authorization("", ""), Ok("Basic Og==".to_owned()));
    assert_eq!(
        authorization("us:er", "pass"),
        Err(CredentialsError::ColonInUser)
    );
    assert_eq!(
        authorization("user\n", "pass"),
        Err(CredentialsError::ControlCharacter)
    );
    assert_eq!(
        authorization("user", "pa\u{7f}ss"),
        Err(CredentialsError::ControlCharacter)
    );

    let credentials = AuxRpcCredentials::from_user_and_password("user", "pass").unwrap();
    let header_value = credentials.header_value();
    assert_eq!(
        header_value.as_bytes(),
        AUTHORIZATION_OF_USER_PASS.as_bytes()
    );
    assert!(header_value.is_sensitive());
}
