package Spring_Security_JWT.auth.security.jwt;

import java.io.IOException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import Spring_Security_JWT.auth.payload.response.TokenStore;
import Spring_Security_JWT.auth.security.services.UserDetailsServiceImpl;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class AuthTokenFilter extends OncePerRequestFilter {
    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private UserDetailsServiceImpl userDetailsService;

    @Autowired
    private TokenStore tokenStore;

    private static final Logger logger = LoggerFactory.getLogger(AuthTokenFilter.class);

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        try {
            String jwt = jwtUtils.getJwtFromRequest(request);
            if (jwt != null) {
                Claims claims = jwtUtils.parseAccessTokenClaims(jwt);
                if (claims != null) {
                    Number ugNumber = claims.get(JwtUtils.CLAIM_USER_GENERATION, Number.class);
                    Long tokenGen = ugNumber != null ? ugNumber.longValue() : null;
                    String username = claims.getSubject();

                    if (!tokenStore.isAccessClaimsRevoked(jwt, claims.getId(), username, tokenGen)) {
                        UserDetails userDetails = userDetailsService.loadUserByUsername(username);
                        if (userDetails.isEnabled() && userDetails.isAccountNonLocked()) {
                            UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                                    userDetails,
                                    null,
                                    userDetails.getAuthorities());
                            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                            SecurityContextHolder.getContext().setAuthentication(authentication);
                        }
                    }
                }
            }
        } catch (Exception e) {
            logger.warn("Cannot set user authentication: {}", e.getClass().getSimpleName());
        }

        filterChain.doFilter(request, response);
    }
}
