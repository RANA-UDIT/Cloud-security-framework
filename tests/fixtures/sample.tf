resource "azurerm_storage_account" "insecure" {
  name                     = "courseprojectstorage"
  resource_group_name      = "course-project"
  location                 = "eastus"
  account_tier             = "Standard"
  account_replication_type = "LRS"

  allow_blob_public_access   = true
  enable_https_traffic_only  = false
  min_tls_version            = "TLS1_0"

  network_rules {
    default_action = "Allow"
  }
}
