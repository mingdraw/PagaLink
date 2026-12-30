import Foundation
import PagaLinkCore
import Security

final class GroupVault: SecureVault {
    let group: String
    init(_ group: String) { self.group = group }

    private func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "app.pagalink.wrapping.v1",
         kSecAttrAccount as String: key, kSecAttrAccessGroup as String: group,
         kSecAttrSynchronizable as String: false]
    }

    func readKey(key: String) -> KeyRead {
        var item = query(key)
        item[kSecReturnData as String] = true
        var result: CFTypeRef?
        switch SecItemCopyMatching(item as CFDictionary, &result) {
        case errSecItemNotFound: return .missing
        case errSecSuccess:
            guard let bytes = result as? Data else { return .unavailable }
            return .found(value: bytes)
        default: return .unavailable
        }
    }

    func writeKey(key: String, value: Data) -> Bool {
        var item = query(key)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecValueData as String] = value
        let result = SecItemAdd(item as CFDictionary, nil)
        if result != errSecDuplicateItem { return result == errSecSuccess }
        return SecItemUpdate(query(key) as CFDictionary,
                             [kSecValueData as String: value] as CFDictionary) == errSecSuccess
    }

    func deleteKey(key: String) -> Bool {
        let result = SecItemDelete(query(key) as CFDictionary)
        return result == errSecSuccess || result == errSecItemNotFound
    }
}
