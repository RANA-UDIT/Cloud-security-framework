resource "azurerm_storage_account" "tiny" {
  name = "tinyacct"
  allow_blob_public_access = true
}
