package com.alibou.security.auth;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class AuthenticationResponse {

//  private String token;

  @JsonProperty("access_token") //It tells Jackson what key name to use in JSON, even if the Java field name is different.
  private String accessToken;       // useful as JSON convention is snake case while java uses camel case

  @JsonProperty("refresh_token")
  private String refreshToken;
}
