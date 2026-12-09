#ifndef GENERAL_H
#define GENERAL_H


#include <stdio.h>
#include <windows.h>


#define okay(msg, ...) printf("[+] " msg "\n", ##__VA_ARGS__)
#define warn(msg, ...) printf("[!] " msg "\n", ##__VA_ARGS__)
#define info(msg, ...) printf("[*] " msg "\n", ##__VA_ARGS__)




#endif //GENERAL_H