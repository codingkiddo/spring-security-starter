package com.codingkiddo.securitystarter.config;

import static org.springframework.security.config.Customizer.withDefaults;

import com.codingkiddo.securitystarter.security.KeyLoader;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Collection;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
@Profile("local")
public class SecurityLocalJwtConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable())
                .cors(withDefaults())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(
                        auth ->
                                auth.requestMatchers("/public/**", "/actuator/health", "/actuator/info", "/auth/**")
                                        .permitAll()
                                        .requestMatchers("/api/admin/**")
                                        .hasRole("ADMIN")
                                        .anyRequest()
                                        .authenticated())
                .oauth2ResourceServer(
                        oauth2 ->
                                oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter())));
        return http.build();
    }

    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(this::authoritiesFromRolesClaim);
        return converter;
    }

    private Collection<GrantedAuthority> authoritiesFromRolesClaim(Jwt jwt) {
        Object rolesObj = jwt.getClaims().get("roles");
        if (rolesObj instanceof List<?> rolesList) {
            // List<SimpleGrantedAuthority> is NOT assignable to Collection<GrantedAuthority>
            List<GrantedAuthority> authorities =
                    rolesList.stream()
                            .map(String::valueOf)
                            .map(r -> r.startsWith("ROLE_") ? r : "ROLE_" + r)
                            .map(r -> (GrantedAuthority) new SimpleGrantedAuthority(r))
                            .toList();
            return authorities;
        }
        return List.of();
    }

    //  private Collection<GrantedAuthority> authoritiesFromRolesClaim(Jwt jwt) {
    //    Object rolesObj = jwt.getClaims().get("roles");
    //    if (rolesObj instanceof List<?> rolesList) {
    //      return rolesList.stream()
    //          .map(String::valueOf)
    //          .map(r -> r.startsWith("ROLE_") ? r : "ROLE_" + r)
    //          .map(SimpleGrantedAuthority::new)
    //          .toList();
    //    }
    //    return List.of();
    //  }

    @Bean
    public UserDetailsService userDetailsService(PasswordEncoder encoder) {
        UserDetails alice =
                User.withUsername("alice").password(encoder.encode("password")).roles("USER").build();
        UserDetails admin =
                User.withUsername("admin")
                        .password(encoder.encode("password"))
                        .roles("USER", "ADMIN")
                        .build();
        UserDetails bob =
                User.withUsername("bob").password(encoder.encode("password")).roles("USER").build();
        return new org.springframework.security.provisioning.InMemoryUserDetailsManager(
                alice, admin, bob);
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration cfg)
            throws Exception {
        return cfg.getAuthenticationManager();
    }

    @Bean
    public RSAPublicKey rsaPublicKey() {
        return KeyLoader.loadPublicKeyPem("keys/public.pem");
    }

    @Bean
    public RSAPrivateKey rsaPrivateKey() {
        return KeyLoader.loadPrivateKeyPem("keys/private.pem");
    }

    @Bean
    public JwtDecoder jwtDecoder(RSAPublicKey publicKey) {
        return NimbusJwtDecoder.withPublicKey(publicKey).build();
    }

    @Bean
    public JwtEncoder jwtEncoder(RSAPublicKey publicKey, RSAPrivateKey privateKey) {
        RSAKey rsaKey =
                new RSAKey.Builder(publicKey).privateKey(privateKey).keyID("local-demo-key").build();
        JWKSet jwkSet = new JWKSet(rsaKey);
        return new NimbusJwtEncoder(new ImmutableJWKSet<SecurityContext>(jwkSet));
    }
}
