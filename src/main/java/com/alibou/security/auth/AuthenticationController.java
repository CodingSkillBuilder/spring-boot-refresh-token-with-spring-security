package com.alibou.security.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.imageio.IIOException;
import java.io.IOException;

@RestController
@RequestMapping("/cruiser/auth")
@RequiredArgsConstructor
public class  AuthenticationController {

  private final AuthenticationService service;

  @PostMapping("/register")
  public ResponseEntity<AuthenticationResponse> register(
      @RequestBody RegisterRequest request
  ) {
    return ResponseEntity.ok(service.register(request));
  }
  @PostMapping("/authenticate")
  public ResponseEntity<AuthenticationResponse> authenticate(
      @RequestBody AuthenticationRequest request
  ) {
    return ResponseEntity.ok(service.authenticate(request));
  }

  /*
   * Why there are NO annotations
   *
   * Some types are special in Spring MVC.
   *
   * When Spring sees these types as method parameters:
   *   - HttpServletRequest
   *   - HttpServletResponse
   *   - HttpSession
   *   - Principal
   *   - Authentication
   *
   * Spring automatically injects them.
   *
   * No @RequestBody
   * No @RequestParam
   * No @RequestHeader
   *
   * This is because these objects already represent
   * the entire HTTP request and response.
   *
   * This mechanism is called Servlet API injection.
   */

  @PostMapping("/")
  public void refreshToken(
          HttpServletRequest request,
          HttpServletResponse response
  ) throws IOException {
    service.refreshToken(request, response);

  }



}
