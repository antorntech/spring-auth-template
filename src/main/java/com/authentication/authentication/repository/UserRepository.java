//package com.authentication.authentication.repository;
//
//import com.authentication.authentication.model.User;
//import org.springframework.data.jpa.repository.JpaRepository;
//import java.util.Optional;
//
//public interface UserRepository extends JpaRepository<User, Long> {
//    Optional<User> findByUsername(String username);
//}


package com.authentication.authentication.repository;

import com.authentication.authentication.model.User;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {
    Optional<User> findByUsername(String username);

    // Pagination এর জন্য current user বাদ দিয়ে ইউজার খুঁজে নেওয়ার method
    Page<User> findByUsernameNot(String username, Pageable pageable);
}
