package com.Security.component;

import java.util.Set;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import com.Security.entity.Role;
import com.Security.entity.User;
import com.Security.repository.RoleRepository;
import com.Security.repository.UserRepository;

import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class DataInitializer implements ApplicationRunner {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(ApplicationArguments args) {


    	// Crea i ruoli se non esistono nel DB
    	Role roleUser = roleRepository.findByName("ROLE_USER")
    	    .orElseGet(() -> {
    	        Role r = new Role();
    	        r.setName("ROLE_USER");
    	        return roleRepository.save(r);
    	    });
    	Role roleAdmin = roleRepository.findByName("ROLE_ADMIN")
    	    .orElseGet(() -> {
    	        Role r = new Role();
    	        r.setName("ROLE_ADMIN");
    	        return roleRepository.save(r);
    	    });


        // ↓↓↓ QUI metti username e password dell'admin ↓↓↓
        if (!userRepository.existsByUsername("admin")) {
            User admin = new User();
            admin.setUsername("admin");                              // ← USERNAME
            admin.setEmail("admin@tuoapp.com");                     // ← EMAIL
            admin.setPassword(passwordEncoder.encode("admin123"));  // ← PASSWORD
            admin.setRoles(Set.of(roleAdmin, roleUser));
            userRepository.save(admin);
        }
        // ↑↑↑ solo qui, non altrove ↑↑↑
    }
}
