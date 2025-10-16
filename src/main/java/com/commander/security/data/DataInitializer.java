package com.commander.security.data;

import com.commander.security.model.ERole;
import com.commander.security.model.Permission;
import com.commander.security.model.Role;
import com.commander.security.repository.PermissionRepository;
import com.commander.security.repository.RoleRepository;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Set;

@Component
@RequiredArgsConstructor
public class DataInitializer {

    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;

    @PostConstruct
    public void seedRolesAndPermissions() {
        // Avoid duplicate seeding
        if (roleRepository.findByName(ERole.ADMIN).isPresent()) return;

        // Save permissions
        Permission readAdmin = permissionRepository.save(new Permission(null, "READ_ADMIN"));
        Permission createAdmin = permissionRepository.save(new Permission(null, "CREATE_ADMIN"));
        Permission deleteAdmin = permissionRepository.save(new Permission(null, "DELETE_ADMIN"));
        Permission updateAdmin = permissionRepository.save(new Permission(null, "UPDATE_ADMIN"));

        Permission readManager = permissionRepository.save(new Permission(null, "READ_MANAGER"));
        Permission createManager = permissionRepository.save(new Permission(null, "CREATE_MANAGER"));
        Permission deleteManager = permissionRepository.save(new Permission(null, "DELETE_MANAGER"));
        Permission updateManager = permissionRepository.save(new Permission(null, "UPDATE_MANAGER"));


        // Create ADMIN role with all permissions
        Role admin = new Role();
        admin.setName(ERole.ADMIN);
        admin.setPermissions(Set.of(readAdmin, createAdmin,deleteAdmin,updateAdmin));
        roleRepository.save(admin);

        // Create MANAGER role with his permissions
        Role moderator = new Role();
        moderator.setName(ERole.MANAGER);
        moderator.setPermissions(Set.of(readManager,createManager,deleteManager,updateManager)); // No READ_USER
        roleRepository.save(moderator);

        Role user = new Role();
        user.setName(ERole.USER);
        roleRepository.save(user);
    }

}
